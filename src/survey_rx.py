"""Record one short block per frequency from a USRP for `cellcap survey`.

Each block goes to stdout as a header (frequency in Hz as u64, gain as f32,
4 bytes of padding) followed by the samples of every antenna in turn, as
complex floats. The gain is chosen per frequency.
"""

import argparse
import os
import struct
import sys
import time

# Keep stdout for samples: UHD and its helpers may print.
out = os.fdopen(os.dup(1), "wb", buffering=0)
os.dup2(2, 1)

import numpy as np  # noqa: E402
import uhd  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--args", default="")
p.add_argument("--subdev", default="A:A")
p.add_argument("--rate", type=float, required=True)
p.add_argument("--samples", type=int, required=True)
p.add_argument("--gain", type=float)
p.add_argument("freqs", type=int, nargs="+")
a = p.parse_args()

usrp = uhd.usrp.MultiUSRP(a.args)
usrp.set_rx_subdev_spec(uhd.usrp.SubdevSpec(a.subdev))
channels = list(range(len(a.subdev.split())))
usrp.set_master_clock_rate(a.rate)
for c in channels:
    usrp.set_rx_rate(a.rate, c)
    usrp.set_rx_antenna("RX2", c)
settings = uhd.usrp.StreamArgs("fc32", "sc16")
settings.channels = channels
stream = usrp.get_rx_stream(settings)
spp = stream.get_max_num_samps()
part = np.empty((len(channels), spp), np.complex64)


def take(n):
    """Exactly n samples per antenna without a gap, or None."""
    data = np.empty((len(channels), n), np.complex64)
    cmd = uhd.types.StreamCMD(uhd.types.StreamMode.num_done)
    cmd.num_samps = n
    cmd.stream_now = False
    cmd.time_spec = uhd.types.TimeSpec(usrp.get_time_now().get_real_secs() + 0.01)
    stream.issue_stream_cmd(cmd)
    meta = uhd.types.RXMetadata()
    got, good = 0, True
    while got < n:
        k = stream.recv(part, meta, 0.5)
        if meta.error_code == uhd.types.RXMetadataErrorCode.timeout:
            return None
        if meta.error_code != uhd.types.RXMetadataErrorCode.none:
            good = False
        k = min(k, n - got)
        data[:, got : got + k] = part[:, :k]
        got += k
    return data if good else None


def tune(hz, gain):
    for c in channels:
        usrp.set_rx_freq(uhd.types.TuneRequest(hz), c)
        usrp.set_rx_gain(gain, c)
    time.sleep(0.01)


gain = 60.0 if a.gain is None else a.gain
for hz in a.freqs:
    tune(hz, gain)
    if a.gain is None:
        for _ in range(5):
            x = take(int(a.rate / 100))
            peak = 0.0 if x is None else float(np.abs(x).max())
            if peak > 0.6 and gain > 0:
                gain = max(0.0, gain - 10)
            elif peak < 0.1 and gain < 76:
                gain = min(76.0, gain + 10)
            else:
                break
            tune(hz, gain)
    for _ in range(4):
        x = take(a.samples)
        if x is not None:
            break
    else:
        sys.exit("the USRP keeps losing samples; is it on a slow USB port?")
    out.write(struct.pack("<Qff", hz, gain, 0.0))
    view = memoryview(x.tobytes())
    while view:
        view = view[out.write(view) :]
