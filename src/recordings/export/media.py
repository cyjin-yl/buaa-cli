"""Private recording derivatives; embedded verbatim by the Rust exporter."""

import contextlib
from fractions import Fraction
import hashlib
import io
import json
import os
import re
import stat
import string
import sys
import wave


MAX_SECONDS = 12 * 60 * 60
MAX_INPUT_BYTES = 8 * 1024**3
MAX_VIDEO_PIXELS = 8192 * 4320
MAX_VIDEO_FRAMES = MAX_SECONDS * 240
MAX_AUDIO_FRAMES = MAX_SECONDS * 1000
MAX_CAMERA_FRAMES = 1500
MAX_SLIDES = 512
MAX_JPEG_BYTES = 32 * 1024**2
MAX_STAGE_JPEG_BYTES = 2 * 1024**3
SLIDE_SAMPLE_SECONDS = 1
SLIDE_STABLE_SAMPLES = 3
SAFE_ALNUM = string.ascii_letters + string.digits
PROJECTION_TS = "presentation.ts"
NATIVE_SLIDES = "native-slides"
NATIVE_INDEX = NATIVE_SLIDES + "/index.json"


class Failure(Exception):
    def __init__(self, reason):
        self.reason = reason


def require(condition, reason):
    if not condition:
        raise Failure(reason)


def integer(value, minimum, maximum):
    require(type(value) is int and minimum <= value <= maximum, "invalid_request")
    return value


def require_mp4_basename(value):
    require(
        isinstance(value, str)
        and 5 <= len(value) <= 240
        and value[0] in SAFE_ALNUM
        and all(character in SAFE_ALNUM + "._-" for character in value)
        and value[-4:].lower() == ".mp4",
        "invalid_request",
    )


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "invalid_request")
        result[key] = value
    return result


def reject_constant(_value):
    raise Failure("invalid_request")


def parse_request(raw):
    require(len(raw) <= 16384, "invalid_request")
    request = json.loads(
        raw,
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
    )
    require(type(request) is dict, "invalid_request")
    require(
        set(request)
        == {"directory", "original", "camera_video", "frame_interval_seconds", "presentation"},
        "invalid_request",
    )
    require(
        isinstance(request["directory"], str)
        and re.fullmatch(r"/proc/self/fd/[0-9]+", request["directory"]),
        "invalid_request",
    )
    require_mp4_basename(request["original"])
    integer(request["camera_video"], 0, 31)
    integer(request["frame_interval_seconds"], 1, 3600)
    presentation = request["presentation"]
    if presentation is not None:
        require(type(presentation) is dict, "invalid_request")
        if set(presentation) == {"native_slides", "index_sha256"}:
            require(presentation["native_slides"] == NATIVE_INDEX
                    and isinstance(presentation["index_sha256"], str)
                    and re.fullmatch(r"[0-9a-f]{64}", presentation["index_sha256"]),
                    "invalid_request")
            return request
        fields = {"file", "video_stream"}
        if "same_replay_track" in presentation:
            fields.add("same_replay_track")
            require(
                presentation["same_replay_track"] is True
                and presentation.get("file") == request["original"]
                and presentation.get("video_stream") == request["camera_video"],
                "invalid_request",
            )
        require(set(presentation) == fields, "invalid_request")
        if presentation["file"] != PROJECTION_TS:
            require_mp4_basename(presentation["file"])
        integer(presentation["video_stream"], 0, 31)
    return request


def rounded_ms(seconds):
    # All elapsed values are nonnegative; round once, exactly, with half up.
    return round_half_up(seconds * 1000)


def round_half_up(value):
    return (value.numerator * 2 + value.denominator) // (2 * value.denominator)


class StageFiles:
    """Own only files/directories created exclusively by this particular stage."""

    def __init__(self, root):
        self.root = root
        self.files = []
        self.directories = []

    def subdirectory(self, name):
        os.mkdir(name, 0o700, dir_fd=self.root)
        try:
            descriptor = os.open(
                name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=self.root,
            )
        except BaseException:
            os.rmdir(name, dir_fd=self.root)
            raise
        self.directories.append((name, descriptor))
        os.fchmod(descriptor, 0o700)
        return descriptor

    def file(self, name, directory=None):
        directory = self.root if directory is None else directory
        descriptor = os.open(
            name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600, dir_fd=directory,
        )
        self.files.append((directory, name))
        try:
            os.fchmod(descriptor, 0o600)
            return os.fdopen(descriptor, "w+b")
        except BaseException:
            os.close(descriptor)
            raise

    def write(self, name, data, directory=None):
        with self.file(name, directory) as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())

    def sync(self):
        for _, descriptor in self.directories:
            os.fsync(descriptor)
        os.fsync(self.root)

    def discard(self):
        # Never remove a pre-existing artifact after an exclusive-open failure.
        for descriptor, name in reversed(self.files):
            try:
                os.unlink(name, dir_fd=descriptor)
            except OSError:
                pass
        for name, descriptor in reversed(self.directories):
            try:
                os.fsync(descriptor)
                os.rmdir(name, dir_fd=self.root)
            except OSError:
                pass
        try:
            os.fsync(self.root)
        except OSError:
            pass

    def close(self):
        for _, descriptor in self.directories:
            os.close(descriptor)


def open_original(root, name):
    descriptor = os.open(
        name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=root,
    )
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode), "invalid_source")
        require(0 < info.st_size <= MAX_INPUT_BYTES, "source_size_limit")
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise


def deny_external_reference(*_args, **_kwargs):
    raise Failure("external_reference")


@contextlib.contextmanager
def open_media(root, name):
    demuxer = "mpegts" if name == PROJECTION_TS else "mov"
    options = {"protocol_whitelist": ""}
    if demuxer == "mov":
        options.update(enable_drefs="0", use_absolute_path="0")
    with open_original(root, name) as source:
        # Custom seekable I/O supplies the sole source. MOV data references are
        # disabled, all URL protocols are denied, and nested I/O is refused too.
        with av.open(
            source, mode="r", format=demuxer, options=options,
            io_open=deny_external_reference,
        ) as container:
            require(0 < len(container.streams) <= 64, "stream_limit")
            if container.duration is not None:
                require(0 <= container.duration <= MAX_SECONDS * av.time_base, "duration_limit")
            yield container


def prepare_stream(stream):
    stream.codec_context.thread_count = 1
    if stream.duration is not None and stream.time_base is not None:
        duration = stream.duration * Fraction(stream.time_base)
        require(0 <= duration <= MAX_SECONDS, "duration_limit")


def video_stream(container, ordinal):
    streams = container.streams.video
    require(ordinal < len(streams), "missing_video")
    stream = streams[ordinal]
    prepare_stream(stream)
    check_dimensions(stream.codec_context.width, stream.codec_context.height)
    stream.codec_context.options = {"max_pixels": str(MAX_VIDEO_PIXELS)}
    return stream


def check_dimensions(width, height):
    require(
        0 < width <= 8192 and 0 < height <= 8192 and width * height <= MAX_VIDEO_PIXELS,
        "dimension_limit",
    )


def native_timestamp(frame):
    require(frame.pts is not None and frame.time_base is not None, "missing_timestamp")
    pts = frame.pts
    time_base = Fraction(frame.time_base)
    require(type(pts) is int and -(2**63) <= pts < 2**63, "invalid_timestamp")
    require(time_base > 0, "invalid_timestamp")
    return pts, time_base, pts * time_base


def video_frames(container, stream):
    origin = previous = None
    for count, frame in enumerate(container.decode(stream), 1):
        require(count <= MAX_VIDEO_FRAMES, "decode_limit")
        check_dimensions(frame.width, frame.height)
        pts, time_base, timestamp = native_timestamp(frame)
        if origin is None:
            origin = timestamp
        require(previous is None or timestamp >= previous, "timestamp_regression")
        elapsed = timestamp - origin
        require(0 <= elapsed <= MAX_SECONDS, "duration_limit")
        previous = timestamp
        metadata = {
            "pts": pts,
            "time_base": [time_base.numerator, time_base.denominator],
            "elapsed_ms": rounded_ms(elapsed),
        }
        yield frame, elapsed, metadata


def export_audio(root, request, files):
    with open_media(root, request["original"]) as container:
        require(len(container.streams.audio) > 0, "missing_audio")
        stream = container.streams.audio[0]
        prepare_stream(stream)
        resampler = av.AudioResampler(format="s16", layout="mono", rate=16000)
        samples = 0
        inserted_silence = 0
        decoded_duration = Fraction(0)
        first_pts = first_time_base = None
        first_timestamp_offset_ms = None
        expected_timestamp = previous_base = None
        timestamp_origin = None
        all_timestamps = True
        with files.file("audio.wav") as output:
            with wave.open(output, "wb") as wav:
                wav.setnchannels(1)
                wav.setsampwidth(2)
                wav.setframerate(16000)

                def consume(converted):
                    nonlocal samples
                    for frame in converted:
                        require(frame.samples >= 0, "invalid_audio")
                        samples += frame.samples
                        require(samples <= MAX_SECONDS * 16000, "duration_limit")
                        pcm = memoryview(frame.planes[0])
                        size = frame.samples * 2
                        require(pcm.nbytes >= size, "invalid_audio")
                        # PyAV s16 is native endian. wave serializes it as LE.
                        wav.writeframesraw(pcm[:size])

                for count, frame in enumerate(container.decode(stream), 1):
                    require(count <= MAX_AUDIO_FRAMES, "decode_limit")
                    require(0 < frame.sample_rate <= 384000, "audio_rate_limit")
                    require(0 < len(frame.layout.channels) <= 32, "audio_channel_limit")
                    require(0 < frame.samples <= frame.sample_rate * 10, "invalid_audio")
                    duration = Fraction(frame.samples, frame.sample_rate)
                    if frame.pts is not None and frame.time_base is not None:
                        pts, base, timestamp = native_timestamp(frame)
                        if timestamp_origin is None:
                            timestamp_origin = timestamp - decoded_duration
                            first_pts = pts
                            first_time_base = [base.numerator, base.denominator]
                            first_timestamp_offset_ms = rounded_ms(decoded_duration)
                        elapsed = timestamp - timestamp_origin
                        require(0 <= elapsed <= MAX_SECONDS, "duration_limit")
                        if expected_timestamp is not None:
                            delta = timestamp - expected_timestamp
                            tolerance = max(base, previous_base)
                            require(delta >= -tolerance, "audio_timestamp_overlap")
                            if delta > tolerance:
                                consume(resampler.resample(None))
                                target = round_half_up(elapsed * 16000)
                                silence = max(0, target - samples)
                                require(samples + silence <= MAX_SECONDS * 16000, "duration_limit")
                                remaining = silence
                                zeros = bytes(64 * 1024)
                                while remaining:
                                    chunk_samples = min(remaining, len(zeros) // 2)
                                    wav.writeframesraw(memoryview(zeros)[:chunk_samples * 2])
                                    remaining -= chunk_samples
                                samples += silence
                                inserted_silence += silence
                                resampler = av.AudioResampler(format="s16", layout="mono", rate=16000)
                        expected_timestamp = timestamp + duration
                        previous_base = base
                    else:
                        all_timestamps = False
                        if expected_timestamp is not None:
                            expected_timestamp += duration
                    decoded_duration += duration
                    require(decoded_duration <= MAX_SECONDS, "duration_limit")
                    consume(resampler.resample(frame))
                # Decoder exhaustion and resampler exhaustion are separate EOFs.
                consume(resampler.resample(None))
                require(samples > 0, "empty_audio")
            output.flush()
            os.fsync(output.fileno())
        return {
            "file": "audio.wav", "sample_rate": 16000, "channels": 1,
            "sample_format": "s16le", "samples": samples,
            "duration_ms": rounded_ms(Fraction(samples, 16000)),
            "native_first_pts": first_pts, "native_time_base": first_time_base,
            "native_first_pts_wav_offset_ms": first_timestamp_offset_ms,
            "all_native_timestamps_present": all_timestamps,
            "inserted_silence_samples": inserted_silence,
            "clock": "wav_relative",
        }


def jpeg_dimensions(width, height):
    check_dimensions(width, height)
    scale = min(Fraction(1), Fraction(1920, width), Fraction(1080, height))
    return max(1, width * scale.numerator // scale.denominator), max(1, height * scale.numerator // scale.denominator)


def encode_jpeg(frame):
    width, height = jpeg_dimensions(frame.width, frame.height)
    converted = frame.reformat(width=width, height=height, format="yuvj444p")
    converted.pts = 0
    converted.time_base = Fraction(1)
    encoder = av.CodecContext.create("mjpeg", "w")
    encoder.width = width
    encoder.height = height
    encoder.pix_fmt = "yuvj444p"
    encoder.time_base = Fraction(1)
    encoder.thread_count = 1
    encoder.options = {"qmin": "3", "qmax": "3"}
    packets = list(encoder.encode(converted))
    packets.extend(encoder.encode(None))
    require(len(packets) == 1, "jpeg_encode_failed")
    require(0 < packets[0].size <= MAX_JPEG_BYTES, "jpeg_size_limit")
    data = bytes(packets[0])
    require(data.startswith(b"\xff\xd8") and data.endswith(b"\xff\xd9"), "jpeg_encode_failed")
    return data, width, height


def export_frames(root, request, files):
    directory = files.subdirectory("frames")
    result = []
    total_bytes = 0
    threshold = Fraction(0)
    interval = request["frame_interval_seconds"]
    with open_media(root, request["original"]) as container:
        stream = video_stream(container, request["camera_video"])
        for frame, elapsed, metadata in video_frames(container, stream):
            if elapsed < threshold:
                continue
            require(len(result) < MAX_CAMERA_FRAMES, "frame_limit")
            data, _, _ = encode_jpeg(frame)
            total_bytes += len(data)
            require(total_bytes <= MAX_STAGE_JPEG_BYTES, "output_limit")
            name = "camera-%04d.jpg" % (len(result) + 1)
            files.write(name, data, directory)
            result.append({"file": "frames/" + name, **metadata})
            threshold = (elapsed // interval + 1) * interval
    require(result, "empty_video")
    return result


def signature(frame):
    small = frame.reformat(width=160, height=90, format="rgb24").to_ndarray()
    # Two-pixel block means reduce codec noise while retaining small text areas.
    return small.astype(np.float32).reshape(45, 2, 80, 2, 3).mean(axis=(1, 3))


def similar(left, right):
    difference = np.abs(left - right).mean(axis=2)
    return float(difference.mean()) <= 2.0 and float(np.mean(difference > 12.0)) <= 0.012


def uniform_blank(value):
    brightness = value.mean(axis=2)
    average = float(brightness.mean())
    # Saturated uniform color can be real slide content; only near-black/white
    # low-variance screens are omitted, with the policy/count in the receipt.
    return (average <= 8.0 or average >= 247.0) and float(brightness.std()) <= 2.0


def write_pdf(files, count, images):
    offsets = [0] * (3 + 3 * count)
    with files.file("slides.pdf") as output, contextlib.closing(images):
        output.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")

        def start(number):
            offsets[number] = output.tell()
            output.write(("%d 0 obj\n" % number).encode("ascii"))

        def object_bytes(number, content):
            start(number)
            output.write(content)
            output.write(b"\nendobj\n")

        object_bytes(1, b"<< /Type /Catalog /Pages 2 0 R >>")
        kids = " ".join("%d 0 R" % (5 + 3 * index) for index in range(count))
        object_bytes(2, ("<< /Type /Pages /Count %d /Kids [%s] >>" % (count, kids)).encode("ascii"))
        for index, (image, size, width, height, color_space) in enumerate(images):
            image_number = 3 + 3 * index
            require(0 < size <= MAX_JPEG_BYTES, "jpeg_size_limit")
            start(image_number)
            header = (
                "<< /Type /XObject /Subtype /Image /Width %d /Height %d "
                "/ColorSpace /%s /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n"
                % (width, height, color_space, size)
            )
            output.write(header.encode("ascii"))
            remaining = size
            while remaining:
                chunk = image.read(min(1024 * 1024, remaining))
                require(chunk, "incomplete_artifact")
                output.write(chunk)
                remaining -= len(chunk)
            output.write(b"\nendstream\nendobj\n")
            content = ("q\n%d 0 0 %d 0 0 cm\n/Im0 Do\nQ\n" % (width, height)).encode("ascii")
            object_bytes(
                image_number + 1,
                ("<< /Length %d >>\nstream\n" % len(content)).encode("ascii")
                + content + b"endstream",
            )
            page = (
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] "
                "/Resources << /XObject << /Im0 %d 0 R >> >> /Contents %d 0 R >>"
                % (width, height, image_number, image_number + 1)
            )
            object_bytes(image_number + 2, page.encode("ascii"))
        cross_reference = output.tell()
        output.write(("xref\n0 %d\n0000000000 65535 f \n" % len(offsets)).encode("ascii"))
        for offset in offsets[1:]:
            require(0 < offset < 10**10, "output_limit")
            output.write(("%010d 00000 n \n" % offset).encode("ascii"))
        output.write(
            ("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
             % (len(offsets), cross_reference)).encode("ascii")
        )
        output.flush()
        os.fsync(output.fileno())


def sampled_pdf_images(directory, pages):
    for page, width, height in pages:
        with open_original(directory, page["file"].split("/")[1]) as image:
            yield image, os.fstat(image.fileno()).st_size, width, height, "DeviceRGB"


def read_native_file(directory, name, limit):
    with open_original(directory, name) as source:
        info = os.fstat(source.fileno())
        require(
            info.st_uid == os.geteuid() and info.st_mode & 0o777 == 0o600
            and info.st_nlink == 1 and info.st_size <= limit,
            "invalid_native_slide_file",
        )
        data = source.read(info.st_size + 1)
        require(len(data) == info.st_size, "incomplete_artifact")
        return data


def native_pdf_images(directory, rows):
    total_bytes = 0
    names = set()
    for row in rows:
        mime = row.get("content_type")
        extension = {"image/jpeg": "jpg", "image/png": "png"}.get(mime)
        require(extension is not None, "invalid_native_slide_index")
        path = row.get("file")
        match = re.fullmatch(r"native-slides/(slide-([0-9]{4})\." + extension + r")", path or "")
        require(match and 1 <= int(match[2]) <= len(rows) and match[2] not in names,
                "invalid_native_slide_index")
        names.add(match[2])
        name = match[1]
        data = read_native_file(directory, name, MAX_JPEG_BYTES)
        require(
            row.get("bytes") == len(data) and row.get("sha256") == hashlib.sha256(data).hexdigest(),
            "native_slide_binding_failed",
        )
        codec = av.CodecContext.create("mjpeg" if extension == "jpg" else "png", "r")
        codec.thread_count = 1
        codec.options = {"max_pixels": str(MAX_VIDEO_PIXELS), "err_detect": "explode"}
        frames = codec.decode(av.Packet(data))
        require(len(frames) == 1, "invalid_native_slide_image")
        frame = frames[0]
        width, height = frame.width, frame.height
        check_dimensions(width, height)
        color_space = "DeviceRGB"
        if extension == "png":
            # The PDF page is white. Flatten transparency at the output image size.
            out_width, out_height = jpeg_dimensions(width, height)
            rgba = frame.reformat(width=out_width, height=out_height, format="rgba").to_ndarray()
            alpha = rgba[:, :, 3:4].astype(np.uint16)
            rgb = (rgba[:, :, :3].astype(np.uint16) * alpha + 255 * (255 - alpha) + 127) // 255
            data, width, height = encode_jpeg(av.VideoFrame.from_ndarray(rgb.astype(np.uint8), format="rgb24"))
        elif frame.format.name == "gray":
            color_space = "DeviceGray"
        elif frame.format.name not in {
            "yuvj420p", "yuvj422p", "yuvj444p", "yuvj440p", "yuvj411p",
            "yuv420p", "yuv422p", "yuv444p", "yuv440p", "yuv411p", "gbrp",
        }:
            data, width, height = encode_jpeg(frame)
        total_bytes += len(data)
        require(total_bytes <= MAX_STAGE_JPEG_BYTES, "output_limit")
        with io.BytesIO(data) as image:
            yield image, len(data), width, height, color_space


def export_native_slides(root, files, index_sha256):
    directory = os.open(
        NATIVE_SLIDES, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root,
    )
    try:
        info = os.fstat(directory)
        require(info.st_uid == os.geteuid() and info.st_mode & 0o777 == 0o700, "invalid_directory")
        index = read_native_file(directory, "index.json", 512 * 1024)
        require(hashlib.sha256(index).hexdigest() == index_sha256, "native_slide_index_binding_failed")
        manifest = json.loads(
            index,
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
        require(type(manifest) is dict and manifest.get("result") in {"downloaded", "partial"},
                "invalid_native_slide_index")
        rows = manifest.get("slides")
        require(type(rows) is list and 0 < len(rows) <= MAX_SLIDES, "invalid_native_slide_index")
        pages = []
        previous = 0
        for row in rows:
            require(type(row) is dict, "invalid_native_slide_index")
            elapsed_ms = row.get("elapsed_ms")
            require(type(elapsed_ms) is int and previous <= elapsed_ms <= 2**64 - 1,
                    "invalid_native_slide_index")
            previous = elapsed_ms
            pages.append({"file": row.get("file"), "elapsed_ms": elapsed_ms})
        write_pdf(files, len(rows), native_pdf_images(directory, rows))
        return {"pdf": "slides.pdf", "pages": pages, "basis": "classroom_native_slide_images",
                "complete": manifest["result"] == "downloaded"}
    finally:
        os.close(directory)


def export_presentation(root, request, files):
    selection = request["presentation"]
    if "native_slides" in selection:
        return export_native_slides(root, files, selection["index_sha256"])
    # Reuse of the primary track requires the caller's explicit replay choice.
    if not selection.get("same_replay_track") and selection["video_stream"] == request["camera_video"]:
        require(selection["file"] != request["original"], "track_not_distinct")
        try:
            camera_stat = os.stat(request["original"], dir_fd=root, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            projection_stat = os.stat(selection["file"], dir_fd=root, follow_symlinks=False)
            require(not os.path.samestat(camera_stat, projection_stat), "track_not_distinct")
    directory = files.subdirectory("slides")
    pages = []
    total_bytes = 0
    blank_samples = 0
    candidate = None
    last_signature = None
    threshold = Fraction(0)
    previous_slot = None
    with open_media(root, selection["file"]) as container:
        stream = video_stream(container, selection["video_stream"])
        for frame, elapsed, metadata in video_frames(container, stream):
            if elapsed < threshold:
                continue
            slot = elapsed // SLIDE_SAMPLE_SECONDS
            threshold = (slot + 1) * SLIDE_SAMPLE_SECONDS
            if previous_slot is not None and slot != previous_slot + 1:
                candidate = None
            previous_slot = slot
            value = signature(frame)
            if uniform_blank(value):
                blank_samples += 1
                candidate = None
                continue
            if last_signature is not None and similar(value, last_signature):
                candidate = None
                continue
            if candidate is not None and similar(value, candidate[0]):
                candidate[3] += 1
            else:
                candidate = [value, frame, metadata, 1]
            if candidate[3] < SLIDE_STABLE_SAMPLES:
                continue
            require(len(pages) < MAX_SLIDES, "page_limit")
            data, width, height = encode_jpeg(candidate[1])
            total_bytes += len(data)
            require(total_bytes <= MAX_STAGE_JPEG_BYTES, "output_limit")
            name = "page-%04d.jpg" % (len(pages) + 1)
            files.write(name, data, directory)
            page = {"file": "slides/" + name, **candidate[2]}
            pages.append((page, width, height))
            last_signature = candidate[0]
            candidate = None
    require(pages, "no_stable_slides")
    write_pdf(files, len(pages), sampled_pdf_images(directory, pages))
    return {
        "pdf": "slides.pdf", "pages": [page for page, _, _ in pages],
        "sample_interval_seconds": SLIDE_SAMPLE_SECONDS,
        "stable_samples_required": SLIDE_STABLE_SAMPLES,
        "blank_screen_policy": "skip_uniform_near_black_or_white",
        "uniform_blank_samples_skipped": blank_samples,
        "trailing_change_unconfirmed": candidate is not None,
    }


def perform_stage(root, receipt, name, action):
    files = StageFiles(root)
    try:
        result = action(files)
        files.sync()
        receipt[name] = result
    except Exception as error:
        files.discard()
        if isinstance(error, Failure):
            reason = error.reason
        elif isinstance(error, FileExistsError):
            reason = "output_exists"
        elif isinstance(error, OSError):
            reason = "io_failed"
        else:
            reason = "decode_or_encode_failed"
        receipt["failures"].append({"stage": name, "reason": reason})
    finally:
        files.close()


def main():
    global av, np
    try:
        import av
        import numpy as np

        require(len(sys.argv) == 2, "invalid_request")
        if sys.argv[1] == "--check":
            # Probe actual color encoding, including encoder flush, without I/O.
            encode_jpeg(av.VideoFrame.from_ndarray(np.zeros((16, 16, 3), dtype=np.uint8), format="rgb24"))
            return 0
        request = parse_request(sys.argv[1])
        root = os.open(request["directory"], os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            info = os.fstat(root)
            require(info.st_uid == os.geteuid() and info.st_mode & 0o777 == 0o700, "invalid_directory")
            receipt = {"audio": None, "frames": None, "presentation": None, "failures": []}
            perform_stage(root, receipt, "audio", lambda files: export_audio(root, request, files))
            perform_stage(root, receipt, "frames", lambda files: export_frames(root, request, files))
            if request["presentation"] is not None:
                perform_stage(root, receipt, "presentation", lambda files: export_presentation(root, request, files))
            final = StageFiles(root)
            try:
                final.write("media.json", json.dumps(receipt, ensure_ascii=True, separators=(",", ":")).encode("ascii"))
                final.sync()
            except BaseException:
                final.discard()
                raise
            return 0
        finally:
            os.close(root)
    except Exception:
        # Never emit backend exception strings, source text, or private paths.
        return 1


if __name__ == "__main__":
    sys.exit(main())
