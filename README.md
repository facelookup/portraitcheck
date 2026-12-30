# portraitcheck (V Module)

Zero-dependency V module for inspecting binary portrait image headers (PNG, JPEG, WebP, GIF) and auditing public visual-search destination URLs.

Maintained by the [Face Lookup](https://facelookup.net/) team to share lightweight, offline conventions for authorized portrait preflight checks and source-link verification. All routines evaluate technical file headers and URL structure locally; visual similarity scores never confirm identity on their own.

## Installation

```sh
v install facelookup.portraitcheck
```

## Quick Start

```v
import facelookup.portraitcheck

fn main() {
	cleaned := portraitcheck.normalize_public_url('https://EXAMPLE.org/p/1?utm_source=demo&id=7#top')!
	println(cleaned.url)  // https://example.org/p/1?id=7
	println(cleaned.host) // example.org

	audited := portraitcheck.classify_match(0.91, cleaned.url, true, 200)!
	println(audited.state) // verifiable
}
```

## Running Tests

```sh
v test .
```

## License

MIT — see [LICENSE](LICENSE).
