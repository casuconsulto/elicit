#!/usr/bin/env bun
// waveform peaks for tuple audio members.
//
// usage: peaks.js <audio-file> [--buckets 160]
// prints a json list of normalized amplitudes (0..1, loudest
// bucket = 1) for a tuple member's "peaks" payload field.
// decodes with ffmpeg to mono 8khz s16le; bucket value is max
// absolute sample in the bucket. bun stdlib + ffmpeg only.
// javascript/bun port of tools/peaks.py (oz 2026-12-31).

export function computePeaks(file, buckets = 160) {
  const proc = Bun.spawnSync(
    ["ffmpeg", "-v", "error", "-i", file, "-ac", "1", "-ar", "8000",
     "-f", "s16le", "-"],
    { stdout: "pipe", stderr: "pipe" });
  if (proc.exitCode !== 0) {
    throw new Error(`ffmpeg failed on ${file}: `
      + new TextDecoder().decode(proc.stderr).slice(0, 200));
  }
  const bytes = proc.stdout;
  const samples = new Int16Array(
    bytes.buffer.slice(bytes.byteOffset,
                       bytes.byteOffset + bytes.byteLength
                         - (bytes.byteLength % 2)));
  if (!samples.length) throw new Error(`no audio decoded from ${file}`);
  const per = Math.max(1, Math.floor(samples.length / buckets));
  const peaks = [];
  for (let i = 0; i < buckets; i++) {
    const chunk = i < buckets - 1
      ? samples.subarray(i * per, (i + 1) * per)
      : samples.subarray(i * per);
    let top = 0;
    for (const s of chunk) top = Math.max(top, Math.abs(s));
    peaks.push(top);
  }
  const top = Math.max(...peaks) || 1;
  return peaks.map((p) => Math.round((p / top) * 1000) / 1000);
}

if (import.meta.main) {
  const argv = process.argv.slice(2);
  let file = null;
  let buckets = 160;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--buckets") buckets = parseInt(argv[++i], 10);
    else file = argv[i];
  }
  if (!file) {
    console.error("usage: peaks.js <audio-file> [--buckets 160]");
    process.exit(2);
  }
  try {
    console.log(JSON.stringify(computePeaks(file, buckets)));
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
}
