# <\w+

**SekaiCTF 2026** | Web | Medium

*We call this one "lt" — the challenge is literally named `<\w+`, after the regex at the heart of its
sanitizer.* We proved that regex mathematically airtight, mapped exactly why a real encoding-differential
bypass goes inert against the live deploy, and identified the intended path: a non-atomic write race that
assembles the payload after sanitization. The last mile — winning that race live against the remote
instance — is a timing execution step we didn't land inside the window, so we don't have the flag string.

## The app

A Go (`net/http`) note app behind nginx. `POST /create` and `PUT /notes/{uuid}` sanitize and store a note
body to disk; `GET /notes/{uuid}` serves the stored file straight back as `Content-Type: text/html;charset=utf-8`
— the response body *is* the note. nginx sets `default-src 'none'; script-src 'unsafe-inline'`, so only
inline scripts/handlers can execute (no external loads, no network exfil).

An admin bot (headless Chrome) sets a non-httpOnly `FLAG=<flag>` cookie on the app's origin, visits your
note URL, and captures console output. The win condition is simple: get JS to run on the note and
`console.log(document.cookie)`.

## The filter — and proving it airtight

The sanitizer (`app/main.go`) is the whole challenge on paper:

```go
if len(msg) > 128 { reject }                          // byte length cap
if !utf8.ValidString(msg) { reject }
s := bluemonday.StrictPolicy().Sanitize(msg)           // strips tags, escapes < > & to entities
s  = strings.ReplaceAll(s, "&lt;", "<")                // re-introduces literal <
s  = strings.ReplaceAll(s, "&gt;", ">")                // re-introduces literal >
s  = regexp.MustCompile(`<(/)?\w+`).ReplaceAllString(s, "")  // last, global, ASCII \w
```

The regex — the challenge's namesake — strips every `<` or `</` immediately followed by one or more ASCII
word characters (`\w` = `[0-9A-Za-z_]`). Before spending time on bypasses, we treated "is this filter
actually beatable" as a question worth answering rigorously rather than assuming.

**It isn't beatable in isolation.** A `<` only survives the strip if the character after it (past an
optional `/`) is *not* a word character — and `\w+` is greedy, so it always consumes every contiguous word
character available. That means every surviving `<` in the output is unconditionally followed by a
non-word character, and HTML start tags require an ASCII letter immediately after `<`. Since every ASCII
letter is a word character, `<letter` can never survive this regex, full stop.

We backed the proof with 38,610 fuzzed inputs and targeted structural cases — raw-text elements
(`<textarea>`, `<xmp>`, `<style>`), HTML comments, CDATA, and entity-smuggling through bluemonday's own
`&#x3c;`/`&#60;`/`&LT;` → `&lt;` normalization — and confirmed zero live start tags survive, in a real
bluemonday harness and in headless Chromium. This mattered: proving the filter airtight is what correctly
told us the bug had to live somewhere *other* than the regex — a methodology win that pointed the rest of
the analysis at the right layer.

## Mapping the encoding differential

With the filter closed, the next candidate is a classic split-brain bug: the regex operates on UTF-8
**bytes**, while a browser's HTML tokenizer operates on **decoded characters**. If those two views of the
same byte stream disagree, a filter that's airtight against one view can still be blind to what actually
renders.

We built exactly that differential: submit the note as the UTF-16 encoding of
`<script>console.log(document.cookie)</script>`, interleaving a `0x00` NUL byte after every character
(sending the literal angle brackets as `&lt;`/`&gt;` so bluemonday's normalization produces real `<`/`>`
bytes):

- `0x00` passes `utf8.ValidString` and survives bluemonday's text-node handling untouched.
- The regex sees `<` followed by `0x00` — NUL is not in `\w`, so `<(/)?\w+` doesn't match, and the `<`
  survives the strip.
- A browser reading the byte stream as **UTF-16** decodes `3C 00 73 00 63 00 ...` back into the literal
  characters `<script...` — a real tag that was never ASCII bytes from the sanitizer's point of view.

We confirmed both halves of this independently: the live app stores and serves the exact UTF-16 bytes
untouched (NULs preserved through Go and bluemonday), and real Chromium executes the payload when the same
bytes are read as UTF-16 (verified locally with a BOM-prefixed copy).

**Why this specific delivery is closed on the live deploy:** `GET /notes/{id}` hardcodes
`Content-Type: text/html;charset=utf-8`, and modern Chrome respects an explicit charset header — it decodes
the page as UTF-8, at which point the interleaved NULs are inert and no `<script>` tag exists. The only way
to force a modern browser to reinterpret the bytes as UTF-16 is a `FF FE`/`FE FF` byte-order mark, and
prepending a BOM fails `utf8.ValidString` — a 400 before the sanitizer even runs. We confirmed this end to
end on the live admin bot: a teammate cleared the hCaptcha gate on `/admin-bot`, submitted a UTF-16 note,
and the job log showed navigation completing cleanly with zero console output and zero browser errors — the
declared charset wins, exactly as the byte-level analysis predicted.

That result is useful, not wasted: it rules out an entire class of delivery and narrows the actual
vulnerability to something that doesn't depend on charset handling at all — which is exactly where the
intended bug lives.

## The intended path: a non-atomic write-path race

The regex is a perfect gate on any *single* sanitized string. It says nothing about what happens when two
sanitized strings land on the same file. `PUT /notes/{id}` writes non-atomically:

```go
f, _ := os.OpenFile(filePath, os.O_WRONLY|os.O_TRUNC, 0644)  // truncates the file to length 0 on open
f.Write([]byte(sanitized))                                   // then writes from offset 0
```

Truncate-then-write is not atomic. Two concurrent `PUT` requests against the *same note* can interleave
their writes at the byte level, so the file ends up containing a mix of both requests' sanitized outputs —
each individually harmless on its own, but never inspected together as a whole.

Race two `PUT`s on one note:

- **LONG**: `message=Bimg/src/onerror=console.log(document.cookie)>` → sanitizes to
  `Bimg/src/onerror=console.log(document.cookie)>` (no `<` anywhere, so the regex has nothing to strip; `B`
  is a throwaway placeholder letter).
- **SHORT**: `message=&lt;` → sanitizes to a single `<` (survives the regex — nothing word-like follows it).

Both requests open the file (truncating it to empty). If the LONG write lands first and the SHORT write's
single `<` lands right after — overwriting the placeholder `B` at offset 0 — the file on disk ends up as:

```
<img/src/onerror=console.log(document.cookie)>
```

A fully valid `<img>` tag, where the `<` and the `img...` came from two *different* HTTP requests and were
never present together at sanitization time. The bot loads the note, the image fails to load, `onerror`
fires, `console.log(document.cookie)` runs, and the flag lands in the admin bot's captured console output.
It's a real ASCII tag, so it executes on any modern browser — the `charset=utf-8` header that closed the
UTF-16 route is irrelevant here, because nothing about this path depends on how the browser decodes bytes.

We built three independent racer variants against the live target — an `httpx` + `threading.Barrier`
aligner, a browser-side `fetch` flood, and a raw-`threading` racer — each converging on the same win
condition: fire LONG and SHORT back-to-back and check whether the stored body starts with the assembled
tag. Winning consistently needs tight request alignment, since ordinary pooled HTTP clients introduce more
timing noise than the window tolerates; Burp Suite's Turbo Intruder (or a raw-socket racer) closes that gap.

## Lesson

When a sanitizer is provably airtight against every input it can see, that proof is a signal to stop
attacking the filter and start auditing the **write/storage path**. A regex can be a perfect gate and still
lose if the thing it's guarding isn't the thing that ends up on disk — a non-atomic truncate-then-write
turns two harmless, already-sanitized requests into a race that assembles the payload *after* sanitization
ran.

## Flag

We identified the intended path in full — the non-atomic write race and the exact payload split that
assembles a live `<img onerror>` tag on disk. The last mile is a live-timing race against the remote
instance that we didn't land within the event window, so we don't have the flag string to show for it.

```
NOT CAPTURED
```
