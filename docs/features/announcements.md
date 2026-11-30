# Announcements reading and declared documents

`buaa announcements` covers the university news center plus separately reviewed college surfaces. Three operations are involved: `list`, `article` and `document`. `buaa schema` publishes the accepted JSON. All three default to offline cache reads; `--online` and `--refresh` are deliberate opt-ins.

`list` and `article` are documented in the emitted schema. This page covers the narrower `document` contract: which original documents the CLI will retrieve, how an attachment hint is selected, and what byte-shape evidence the reply carries.

## Declared hints, never inferred paths

Article reads surface attachment links as *hints only*. A hint records the literal `href` the page declared and its visible text. The reader never downloads, rewrites, percent-decodes or resolves a hint into an unadvertised URL, and it never reduces a hint to a guessed file name.

`document` accepts:

- `article_url` — a reviewed HTTPS SCSE or Chemistry (`sce`) article URL, exactly as `buaa schema` describes.
- `attachment_ordinal` — an optional 1-based ordinal from 1 through 32 into the attachment hints **retained for that article**.
- `source_page` — the Chemistry source-listing ordinal; default 1. SCSE rejects it.

The ordinal is resolved against the retained article snapshot. The command re-reads only the selected document; to see a changed declaration the caller must refresh the article separately.

Selection rules:

- Omit `attachment_ordinal` to keep the historical default: the original PDF declared by the owned `showVsbpdfIframe` viewer on that article.
- With an ordinal, the hint at that position is resolved only if the article itself declared it. A hint that resolves to a foreign host, a non-HTTPS URL, credentials, a custom port, a fragment, an undeclared query, a non-document path, or a container kind without a reviewed byte-shape validator is refused. The command never falls back to the default PDF or to another hint.
- An ordinal beyond the retained hint count is refused as `unsupported`; the cache state, not the caller, decides how many hints exist.

Hints stay visible on `article` output under `attachments.hints` (`found`, `hints_truncated`, and a note that the articles themselves are not downloaded). The command does not claim a hint set is complete when the 32-hint budget truncated it.

## Reviewed byte shapes

Each retrieved document is admitted by a distinct validator before an immutable cache entry is reused or released. Every validator reports the document `kind` and the byte shape it checked; none of them parses content, extracts text, verifies a publisher signature or certifies safety.

| Declared kind | Framing checked | Accepted media family (missing and `application/octet-stream` also admitted) |
| --- | --- | --- |
| `pdf` | `%PDF-` header and a `%%EOF` marker in the last 1 KiB | `application/pdf` |
| `docx` | ZIP local header at offset 0 plus central-directory end record | the OOXML wordprocessing type, `application/zip`, `application/x-zip-compressed` |
| `xlsx` | same ZIP framing | the OOXML spreadsheet type, `application/zip`, `application/x-zip-compressed` |
| `pptx` | same ZIP framing | the OOXML presentation type, `application/zip`, `application/x-zip-compressed` |
| `zip` | same ZIP framing | `application/zip`, `application/x-zip-compressed` |
| `ofd` | same ZIP framing; OFD is a ZIP-shaped container | `application/ofd` |
| `txt` | valid UTF-8, no NUL bytes; BOM reported | `text/plain` (any charset parameter) |
| `doc` / `xls` / `ppt` | compound-file (OLE2) header magic, 512-byte minimum header, major version 3 or 4 | the matching `application/msword` / `application/vnd.ms-excel` / `application/vnd.ms-powerpoint` |

The ZIP end-of-central-directory record is searched only in the reviewed tail window (comment length at most 65 535 bytes). A body that merely starts with `PK\x03\x04` and has no central directory is refused, as is an HTML login page served under any of these kinds.

An admitted reply has the same overall shape for every kind:

- `document` — `media_type`, `kind`, `byte_length`, `sha256`, `content_base64`, `byte_shape`.
- `retrieval` — the source URL, cache status, body digest and HTTP metadata of the document response.
- `verification` — `hash_scope: "retrieved_document_bytes"`, `byte_shape_checked: true`, `pdf_framing_checked` (PDF only), and explicit `false` for external checksum, publisher signature, safety scan and content correctness.
- `completeness` — one source-declared document; other attachments, preview images, text extraction and OCR are all reported as not performed.

## Per-college coverage

| College | Article hints surfaced | `document` support | Retrievable today |
| --- | --- | --- | --- |
| SCSE (`scse`) | `/system/_content/download.jsp` attachment links with their declared text | yes: default viewer PDF, or one declared JSP hint by ordinal | viewer-declared `/__local/...pdf` originals |
| Chemistry (`sce`) | `div.v_news_content` document links declared by the article | yes: default viewer PDF, or one declared article hint by ordinal | viewer-declared originals and declared `/__local/...pdf` hints |
| SEPE | three declared JSP siblings in the article scope | no `document` arm | hints only |
| MSE | source-ordered document links in the article body | no `document` arm | hints only |
| Other colleges | article-level hints where the reader documents them | no `document` arm | hints only |

Only the SCSE and Chemistry readers have a reviewed `document` arm. The other college readers surface hints on `article` output but reject `document` input for their host, so nothing about an unverified document route is claimed.

## What stays live-only

The following are deliberately outside the offline slice and remain unverified where they require a campus request:

- Byte fetch for declared non-PDF attachments and CMS JSP download links. The reviewed transport profile for these two hosts still admits only query-free board/article paths plus the `/__local/.../<hex>_<hex>_<size>.pdf` corpus. A declared JSP download or non-PDF hint therefore stops at the reviewed transport boundary with `egress_denied` instead of being fetched through an unreviewed namespace. Hint resolution, kind classification and byte-shape validation are offline-proven; live retrieval of those kinds is not claimed.
- Preview images (`vsb_pdf_image_data`) and every other attachment; they are reported, never fetched or promoted to the original.
- Text extraction, OCR and table reconstruction from any document.
- Publisher signatures, external published checksums, malware/safety scans and content correctness. The reply carries `false` for each of these.
- Article discovery for a changed declaration. `document --refresh` revalidates only the selected document; it does not refresh the article, its listing or a directory attribution.
