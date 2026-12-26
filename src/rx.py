# cellcap receiver: decode several GSM channels at once from one wideband SDR stream
# with gr-gsm, and send the GSMTAP frames to a local UDP port. cellcap runs it as
# `python3 - ARGS` with this file on standard input. Receive only.
import argparse
import signal
import sys
import threading

import osmosdr
from gnuradio import filter as grfilter
from gnuradio import gr, gsm, network
from gnuradio.filter import firdes

OSR = 4
CHANNEL_RATE = 1e6  # each channel is cut out of the wide stream at about this rate

p = argparse.ArgumentParser()
p.add_argument('--device', required=True, help='gr-osmosdr device arguments')
p.add_argument('--kind', choices=['hackrf', 'uhd', 'other'], default='other')
p.add_argument('--antennas', type=int, choices=[1, 2], default=1, help='USRP receive inputs')
p.add_argument('--amp', action='store_true', help='HackRF front-end amplifier')
p.add_argument('--gain', type=float, required=True)
p.add_argument('--ppm', type=float, default=0)
p.add_argument('--rate', type=float, required=True)
p.add_argument('--centre', type=float, required=True)
p.add_argument('--port', required=True)
p.add_argument('freqs', nargs='+', type=float)
o = p.parse_args()


def osmosdr_source():
    s = osmosdr.source(args='numchan=1 ' + o.device)
    s.set_sample_rate(o.rate)
    s.set_center_freq(o.centre, 0)
    s.set_freq_corr(o.ppm, 0)
    s.set_dc_offset_mode(2, 0)
    s.set_iq_balance_mode(0 if o.kind == 'uhd' else 2, 0)
    s.set_gain_mode(False, 0)
    if o.kind == 'hackrf':
        # gr-osmosdr maps its one gain onto the front-end amplifier only; share
        # it between the IF (8 dB steps) and baseband (2 dB steps) stages.
        stage = min(40, max(0, round(o.gain * 0.6 / 8) * 8))
        s.set_gain(14 if o.amp else 0, 'RF', 0)
        s.set_gain(stage, 'IF', 0)
        s.set_gain(min(62, max(0, round((o.gain - stage) / 2) * 2)), 'BB', 0)
    else:
        s.set_gain(o.gain, 0)
    s.set_bandwidth(o.rate * 0.9, 0)
    return s, s.get_sample_rate()


def dual_uhd_source():
    from gnuradio import uhd
    args = ','.join(a for a in o.device.split(',') if a != 'uhd' and not a.startswith(('uhd=', 'subdev=')))
    s = uhd.usrp_source(args + ',num_recv_frames=256',
                        uhd.stream_args(cpu_format='fc32', otw_format='sc16', channels=[0, 1]))
    s.set_subdev_spec('A:A A:B', 0)
    s.set_samp_rate(o.rate)
    for c in (0, 1):
        s.set_antenna('RX2', c)
        s.set_gain(o.gain, c)
        s.set_bandwidth(o.rate * 0.9, c)
        s.set_center_freq(o.centre * (1 + o.ppm * 1e-6), c)
    return s, s.get_samp_rate()


class Receiver(gr.top_block):
    def __init__(self):
        super().__init__('cellcap-rx')
        source, rate = dual_uhd_source() if o.antennas == 2 else osmosdr_source()
        decimation = max(1, int(rate // CHANNEL_RATE))
        channel_rate = rate / decimation
        taps = firdes.low_pass(1, rate, 125e3, 150e3)
        sink = network.socket_pdu('UDP_CLIENT', '127.0.0.1', o.port, 1500, False)
        self.kept = [source, sink]
        for output in range(o.antennas):
            for f in o.freqs:
                cut = grfilter.freq_xlating_fir_filter_ccf(decimation, taps, f - o.centre, rate)
                resample = gsm.gsm_input(ppm=0, osr=OSR, fc=f, samp_rate_in=channel_rate)
                receiver = gsm.receiver(OSR, [gsm.arfcn.downlink2arfcn(f)], [], False)
                clock = gsm.clock_offset_control(f, channel_rate, OSR)
                self.connect((source, output), cut, resample, receiver)
                self.msg_connect(receiver, 'measurements', clock, 'measurements')
                self.msg_connect(clock, 'ctrl', resample, 'ctrl_in')
                self.kept += [cut, resample, receiver, clock]
                # Broadcast and common channels on timeslot 0, SDCCH/8 on timeslot 1.
                for demap in (gsm.gsm_bcch_ccch_sdcch4_demapper(timeslot_nr=0),
                              gsm.gsm_sdcch8_demapper(timeslot_nr=1)):
                    decode = gsm.control_channels_decoder()
                    self.msg_connect(receiver, 'C0', demap, 'bursts')
                    self.msg_connect(demap, 'bursts', decode, 'bursts')
                    self.msg_connect(decode, 'msgs', sink, 'pdus')
                    self.kept += [demap, decode]
        print(f'cellcap-rx: {len(o.freqs)} channel(s) on {o.antennas} input(s), '
              f'{o.centre / 1e6:.3f} MHz at {rate / 1e6:g} MS/s', file=sys.stderr, flush=True)


stop = threading.Event()
for number in (signal.SIGINT, signal.SIGTERM):
    signal.signal(number, lambda *_: stop.set())
receiver = Receiver()
receiver.start()
while not stop.wait(0.2):
    pass
receiver.stop()
receiver.wait()
