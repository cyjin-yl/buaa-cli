# Player-synchronized subtitle service

`buaa recordings subtitles serve` materializes one caller-supplied normalized
native subtitle track as a local SRT or WebVTT file and launches an installed
mpv or VLC player against caller-supplied local media. It is the local delivery
half of the native subtitle capability: it does not read a native response,
does not download media, and does not verify that the track belongs to the
media being played.

## Provenance

The track comes from an earlier `buaa recordings subtitles` import or
`... subtitles export` request and keeps that request's facts:

- source order, text and translation are passed through exactly as supplied;
- timing is already the exact integer-second-to-millisecond conversion applied
  by import;
- language, speaker and missing timing are never invented;
- the caller attests authorization (`authorized: true`); rights are not
  verified;
- the whole operation is offline (`network_access: false`,
  `source_objects_fetched: false`, `catalog_modified: false`).

The command repeats the provenance in `track.source_provenance` and
`track.time_provenance`; it does not re-derive or re-normalize cue text.

## Serve contract

Input is JSON on stdin. `segments`, `player` and `media` are required.

```sh
printf '%s\n' '{
  "authorized": true,
  "player": "mpv",
  "headless": true,
  "media": {"path": "/private/media/lecture.mp4"},
  "private_dir": "/private/subtitles",
  "seek_seconds": 0,
  "max_seconds": 120,
  "segments": [
    {"source_order": 1, "start_ms": 1000, "end_ms": 2000,
     "text": "cue text", "translation": ""}
  ]
}' | buaa recordings subtitles serve
```

- `subtitle_path` (optional): an existing SRT or WebVTT file. Its extension
  selects the subtitle format, and the file is opened through an admitted
  descriptor without being rewritten.
- `format` (`srt` or `vtt`, optional, default `srt`): format for a generated
  file. It is refused together with `subtitle_path`.
- `private_dir` (required when `subtitle_path` is absent): an existing
  owner-controlled `0700` absolute directory with no symlink components. The
  segments are written there through the reviewed temporary-subtitle path,
  re-checked against the created inode before launch, and removed when the
  bounded run ends.
- `media`: exactly one absolute owner-controlled local media path, with the
  same admission and optional `receipt_path` binding as `recordings replay`.
  Remote media is refused because no generic governed media-origin profile
  exists.
- `seek_seconds` and `max_seconds` (default 120, bounded 1-3600) are passed to
  the player and to the run limit.

The player receives the media and subtitle through `/proc/self/fd/N` names
backed by admitted descriptors that stay open for the whole child lifetime, so
a pathname replacement cannot change what it opens. The child runs under
replay's fork boundary: inherited descriptors are closed, AF_INET sockets and
io_uring are denied by seccomp, and the run is stopped with SIGTERM followed by
SIGKILL once `max_seconds` elapses.

The response preserves the subtitle-service honesty flags
(`language_invented: false`, `speaker_invented: false`,
`missing_timing_invented: false`, `synchronization.live_updates:
"caller_responsibility"`, `rendering_verified: false`) and adds the observed
facts:

- `subtitle`: submitted format, byte length, SHA-256 and whether the file was
  generated in the private directory or supplied by the caller;
- `media`: local byte length, SHA-256 and `operator_asserted` or
  `local_receipt_match` binding;
- `submitted`: descriptor and argv facts, seek and run bound;
- `bounded_run` and `observed_exit`: process launch, stop reason, and the
  child's exit code or signal.

`buaa schema` exposes the same contract as `subtitles-serve`.

## What remains unverified

Process launch and the exact argv are observed. Rendering is not:

- whether mpv or VLC actually displays the cues, with which font or style, is
  unknown;
- subtitle/media synchronization, including any drift between the supplied
  millisecond times and the player clock, is unknown;
- physical audio output and live playback are unknown;
- live subtitle updates are the caller's responsibility;
- the native track is not bound to the media: nothing here proves that the
  supplied cues belong to the supplied file, that the file is the recording
  the track came from, or that the caller has rights to either;
- the media may change in place during hashing or playback, so the reported
  digest is a snapshot of the admitted descriptors at admission time.

A nonzero or signalled exit is reported as observed, not converted into a
rendering verdict. `result: "track_served"` records that the materialized track
was submitted to the player process, not that the player accepted or rendered
it.
