use crate::net::Error;
use crate::recordings::subtitle_export;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const RATE: u64 = 16_000;
const WINDOW: u64 = 28 * RATE;
const STRIDE: u64 = 27 * RATE;
const TICKS_PER_SECOND: u64 = 10_000_000;
const TICKS_PER_SAMPLE: u64 = TICKS_PER_SECOND / RATE;
const TICKS_PER_MILLISECOND: u64 = TICKS_PER_SECOND / 1_000;
const MAX_ROWS: u64 = 20_000;
const MAX_TSV_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RECEIPT_BYTES: u64 = 1024 * 1024;
const TSV_HEADER: &str = "window_index\tstart_seconds\tend_seconds\ttext";

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Transcript {
    Segments {
        segments: Vec<Value>,
    },
    Openvino {
        runner: PathBuf,
        model_dir: PathBuf,
        model_manifest: PathBuf,
    },
}

impl Transcript {
    pub(super) fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Segments { segments } => {
                if segments.is_empty() || segments.len() as u64 > MAX_ROWS {
                    return Err(super::invalid());
                }
                for segment in segments {
                    let start = segment["start_ms"].as_u64().ok_or_else(super::invalid)?;
                    let end = segment["end_ms"].as_u64().ok_or_else(super::invalid)?;
                    let text = segment["text"].as_str().ok_or_else(super::invalid)?;
                    if start > end || text.len() > 8192 {
                        return Err(super::invalid());
                    }
                }
                Ok(())
            }
            Self::Openvino {
                runner,
                model_dir,
                model_manifest,
            } => {
                for (path, directory) in [
                    (runner.as_path(), false),
                    (model_dir.as_path(), true),
                    (model_manifest.as_path(), false),
                ] {
                    super::checked_path(path)?;
                    let metadata = std::fs::metadata(path).map_err(|_| super::invalid())?;
                    if (directory && !metadata.is_dir()) || (!directory && !metadata.is_file()) {
                        return Err(super::invalid());
                    }
                }
                Ok(())
            }
        }
    }

    pub(super) fn export(
        &self,
        python: &Path,
        dir: &File,
        audio: Option<(&str, u64)>,
    ) -> Result<Value, Error> {
        match self {
            Self::Segments { segments } => {
                let body = serde_json::to_vec(&SegmentDocument {
                    schema: 1,
                    basis: "operator_supplied_segments",
                    segments,
                })
                .map_err(|_| super::unavailable())?;
                super::write_private(dir, "transcript.json", &body)?;
                let cues = segments.iter().filter(|row| has_text(row)).count();
                let (srt, srt_failure) = if cues == 0 {
                    (None, None)
                } else {
                    write_srt(dir, segments)
                };
                Ok(json!({
                    "basis": "operator_supplied_segments",
                    "json": "transcript.json",
                    "srt": srt,
                    "srt_failure": srt_failure,
                    "cues": cues,
                }))
            }
            Self::Openvino {
                runner,
                model_dir,
                model_manifest,
            } => {
                let (audio_sha256, samples) = audio.ok_or_else(super::invalid)?;
                if !super::valid_sha256(audio_sha256) {
                    return Err(super::invalid());
                }
                let expected = samples.div_ceil(STRIDE);
                if expected > MAX_ROWS || samples.checked_mul(TICKS_PER_SAMPLE).is_none() {
                    return Err(super::invalid());
                }
                let root = super::fd_path(dir);
                let mut command = Command::new(python);
                command
                    .arg("-I")
                    .arg("-B")
                    .arg(runner)
                    .arg("--audio")
                    .arg(root.join("audio.wav"))
                    .arg("--model-dir")
                    .arg(model_dir)
                    .arg("--model-manifest")
                    .arg(model_manifest)
                    .arg("--output-dir")
                    .arg(root.join("asr"))
                    .args(["--device", "CPU", "--threads", "1"]);
                // A failed run may retain its private checkpoint. Never remove or retry it.
                super::run_child(&mut command, dir, super::STAGE_DEADLINE)
                    .map_err(|_| super::unavailable())?;
                let asr = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                    .open(root.join("asr"))
                    .map_err(|_| super::unavailable())?;
                let asr_root = super::fd_path(&asr);
                let tsv = bounded_read(
                    &asr_root.join("baseline-openvino-glossary-raw.tsv"),
                    MAX_TSV_BYTES,
                )?;
                let receipt_bytes = bounded_read(
                    &asr_root.join("baseline-openvino-run.json"),
                    MAX_RECEIPT_BYTES,
                )?;
                let receipt: RunReceipt =
                    serde_json::from_slice(&receipt_bytes).map_err(|_| super::unavailable())?;
                receipt.validate(audio_sha256, samples, expected, &tsv)?;
                let mut rows = parse_rows(&tsv, samples, expected)?;
                let cues = rows.iter().filter(|row| has_text(row)).count();
                // Serialize all windows before removing silent rows for SRT rendering.
                // This retains the source EOF even when the last window has no speech.
                let body = serde_json::to_vec(&AutomaticDocument {
                    schema: 1,
                    basis: "automatic_openvino",
                    automatic: true,
                    timing_basis: "inference_windows_not_word_alignment",
                    audio: &receipt.audio,
                    coverage: &receipt.coverage,
                    result_digest: &receipt.result_digest,
                    text_cues: cues,
                    rows: &rows,
                })
                .map_err(|_| super::unavailable())?;
                super::write_private(dir, "transcript.json", &body)?;
                rows.retain(has_text);
                let (srt, srt_failure) = write_srt(dir, &rows);
                Ok(json!({
                    "basis": "automatic_openvino",
                    "automatic": true,
                    "timing_basis": "inference_windows_not_word_alignment",
                    "json": "transcript.json",
                    "srt": srt,
                    "srt_failure": srt_failure,
                    "cues": cues,
                    "coverage_rows": expected,
                    "eof_covered": true,
                    "text_status": if cues == 0 { "no_text_cues" } else { "text_cues" },
                }))
            }
        }
    }
}

fn write_srt(dir: &File, segments: &[Value]) -> (Option<&'static str>, Option<&'static str>) {
    if segments.is_empty() {
        return (None, None);
    }
    let Ok(srt) = subtitle_export::srt(segments) else {
        return (None, Some("srt_unrepresentable"));
    };
    if super::write_private(dir, "transcript.srt", srt.as_bytes()).is_err() {
        return (None, Some("srt_write_failed"));
    }
    (Some("transcript.srt"), None)
}

#[derive(Serialize)]
struct SegmentDocument<'a> {
    schema: u8,
    basis: &'static str,
    segments: &'a [Value],
}

#[derive(Serialize)]
struct AutomaticDocument<'a> {
    schema: u8,
    basis: &'static str,
    automatic: bool,
    timing_basis: &'static str,
    audio: &'a AudioBinding,
    coverage: &'a Coverage,
    result_digest: &'a str,
    text_cues: usize,
    rows: &'a [Value],
}

#[derive(Deserialize, Serialize)]
struct AudioBinding {
    sha256: String,
    samples: u64,
    rate: u64,
    channels: u64,
}

#[derive(Deserialize, Serialize)]
struct Coverage {
    expected_windows: u64,
    written_windows: u64,
    first_start_seconds: String,
    last_end_seconds: String,
    eof_samples: u64,
    eof_covered: bool,
}

#[derive(Deserialize)]
struct RunBinding {
    schema: u64,
    audio_sha256: String,
    audio_samples: u64,
    audio_rate: u64,
    audio_channels: u64,
    window_seconds: u64,
    stride_seconds: u64,
}

#[derive(Deserialize)]
struct RunReceipt {
    schema: u64,
    status: String,
    audio: AudioBinding,
    binding: RunBinding,
    coverage: Coverage,
    output_rows: u64,
    result_digest: String,
}

impl RunReceipt {
    fn validate(&self, sha256: &str, samples: u64, expected: u64, tsv: &[u8]) -> Result<(), Error> {
        let audio = &self.audio;
        let binding = &self.binding;
        let coverage = &self.coverage;
        let digest = format!("{:x}", Sha256::digest(tsv));
        if self.schema != 1
            || self.status != "complete"
            || audio.sha256 != sha256
            || audio.samples != samples
            || audio.rate != RATE
            || audio.channels != 1
            || binding.schema != 1
            || binding.audio_sha256 != sha256
            || binding.audio_samples != samples
            || binding.audio_rate != RATE
            || binding.audio_channels != 1
            || binding.window_seconds != WINDOW / RATE
            || binding.stride_seconds != STRIDE / RATE
            || coverage.expected_windows != expected
            || coverage.written_windows != expected
            || coverage.first_start_seconds != "0"
            || seconds_ticks(&coverage.last_end_seconds)? != samples * TICKS_PER_SAMPLE
            || coverage.eof_samples != samples
            || !coverage.eof_covered
            || self.output_rows != expected
            || self.result_digest != digest
        {
            return Err(super::unavailable());
        }
        Ok(())
    }
}

fn bounded_read(path: &Path, maximum: u64) -> Result<Vec<u8>, Error> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| super::unavailable())?;
    let metadata = file.metadata().map_err(|_| super::unavailable())?;
    if !metadata.is_file() || metadata.len() > maximum {
        return Err(super::unavailable());
    }
    let mut bytes = Vec::new();
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| super::unavailable())?;
    if bytes.len() as u64 > maximum {
        return Err(super::unavailable());
    }
    Ok(bytes)
}

fn seconds_ticks(text: &str) -> Result<u64, Error> {
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction))
            if !fraction.is_empty() && fraction.len() <= 7 && !fraction.ends_with('0') =>
        {
            (whole, fraction)
        }
        Some(_) => return Err(super::unavailable()),
        None => (text, ""),
    };
    if whole.is_empty()
        || (whole.len() > 1 && whole.starts_with('0'))
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(super::unavailable());
    }
    let whole = whole.parse::<u64>().map_err(|_| super::unavailable())?;
    let fractional = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<u64>().map_err(|_| super::unavailable())?
            * 10_u64.pow(7 - fraction.len() as u32)
    };
    whole
        .checked_mul(TICKS_PER_SECOND)
        .and_then(|ticks| ticks.checked_add(fractional))
        .ok_or_else(super::unavailable)
}

fn unescape_tsv(text: &str) -> Result<String, Error> {
    let mut decoded = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(character) = chars.next() {
        match character {
            '\\' => decoded.push(match chars.next() {
                Some('\\') => '\\',
                Some('t') => '\t',
                Some('n') => '\n',
                Some('r') => '\r',
                _ => return Err(super::unavailable()),
            }),
            '\t' | '\n' | '\r' => return Err(super::unavailable()),
            _ => decoded.push(character),
        }
    }
    Ok(decoded)
}

fn has_text(row: &Value) -> bool {
    row.get("text")
        .and_then(Value::as_str)
        .is_some_and(|text| !text.trim().is_empty())
}

fn parse_rows(tsv: &[u8], samples: u64, expected: u64) -> Result<Vec<Value>, Error> {
    let text = std::str::from_utf8(tsv).map_err(|_| super::unavailable())?;
    let body = text.strip_suffix('\n').ok_or_else(super::unavailable)?;
    let mut lines = body.split('\n');
    if lines.next() != Some(TSV_HEADER) {
        return Err(super::unavailable());
    }
    let mut rows = Vec::new();
    for (index, line) in lines.enumerate() {
        if index as u64 >= expected {
            return Err(super::unavailable());
        }
        let mut fields = line.split('\t');
        let index_field = fields.next().ok_or_else(super::unavailable)?;
        let start_field = fields.next().ok_or_else(super::unavailable)?;
        let end_field = fields.next().ok_or_else(super::unavailable)?;
        let text_field = fields.next().ok_or_else(super::unavailable)?;
        if fields.next().is_some()
            || !index_field.bytes().all(|byte| byte.is_ascii_digit())
            || (index_field.len() > 1 && index_field.starts_with('0'))
            || index_field.parse::<usize>().ok() != Some(index)
        {
            return Err(super::unavailable());
        }
        // The row index is bounded by MAX_ROWS before computing sample offsets.
        let start_sample = index as u64 * STRIDE;
        let end_sample = (start_sample + WINDOW).min(samples);
        let start_ticks = seconds_ticks(start_field)?;
        let end_ticks = seconds_ticks(end_field)?;
        if start_sample >= end_sample
            || start_ticks != start_sample * TICKS_PER_SAMPLE
            || end_ticks != end_sample * TICKS_PER_SAMPLE
        {
            return Err(super::unavailable());
        }
        let text = unescape_tsv(text_field)?;
        let start_ms = start_ticks / TICKS_PER_MILLISECOND;
        // Round the end outward so a sub-millisecond trailing window remains representable.
        let end_ms = end_ticks.div_ceil(TICKS_PER_MILLISECOND);
        rows.push(json!({
            "window_index": index,
            "window_index_field": index_field,
            "start_seconds": start_field,
            "end_seconds": end_field,
            "start_sample": start_sample,
            "end_sample": end_sample,
            "start_ms": start_ms,
            "end_ms": end_ms,
            "text": text,
        }));
    }
    if rows.len() as u64 != expected {
        return Err(super::unavailable());
    }
    Ok(rows)
}
