#!/usr/bin/env python3
"""waveform peaks for tuple audio members.

usage: peaks.py <audio-file> [--buckets 160]
prints a json list of normalized amplitudes (0..1, loudest bucket = 1)
for a tuple member's "peaks" payload field. decodes with ffmpeg to
mono 8khz s16le; bucket value is max absolute sample in the bucket.
stdlib + ffmpeg only.
"""
import argparse
import array
import json
import subprocess
import sys


def compute_peaks(path, buckets=160):
    """normalized peak amplitudes for path, `buckets` values in 0..1."""
    proc = subprocess.run(
        ["ffmpeg", "-v", "error", "-i", path, "-ac", "1", "-ar", "8000",
         "-f", "s16le", "-"],
        capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"ffmpeg failed on {path}: {proc.stderr.decode()[:200]}")
    samples = array.array("h")
    samples.frombytes(proc.stdout[:len(proc.stdout) // 2 * 2])
    if not samples:
        raise RuntimeError(f"no audio decoded from {path}")
    per = max(1, len(samples) // buckets)
    peaks = []
    for i in range(buckets):
        chunk = samples[i * per:(i + 1) * per] if i < buckets - 1 \
            else samples[i * per:]
        peaks.append(max((abs(s) for s in chunk), default=0))
    top = max(peaks) or 1
    return [round(p / top, 3) for p in peaks]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--buckets", type=int, default=160)
    args = ap.parse_args()
    try:
        print(json.dumps(compute_peaks(args.path, args.buckets)))
    except RuntimeError as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
