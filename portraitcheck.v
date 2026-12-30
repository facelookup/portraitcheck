module portraitcheck

import math
import net.urllib

pub struct ImageHeader {
pub:
	format string
	width  u32
	height u32
}

pub struct NormalizedUrl {
pub:
	url  string
	host string
}

pub enum MatchState {
	verifiable
	source_only
	thumbnail_only
	unreachable
}

pub struct AuditedMatch {
pub:
	state          MatchState
	similarity     f64
	normalized_url string
	host           string
	note           string
}

const tracking_params = [
	'utm_source',
	'utm_medium',
	'utm_campaign',
	'utm_term',
	'utm_content',
	'fbclid',
	'gclid',
	'ref',
]

fn read_u16_be(b []u8, off int) u32 {
	return (u32(b[off]) << 8) | u32(b[off + 1])
}

fn read_u16_le(b []u8, off int) u32 {
	return u32(b[off]) | (u32(b[off + 1]) << 8)
}

fn read_u32_be(b []u8, off int) u32 {
	return (u32(b[off]) << 24) | (u32(b[off + 1]) << 16) | (u32(b[off + 2]) << 8) | u32(b[off + 3])
}

fn read_u32_le(b []u8, off int) u32 {
	return u32(b[off]) | (u32(b[off + 1]) << 8) | (u32(b[off + 2]) << 16) | (u32(b[off + 3]) << 24)
}

// inspect_image_header parses format and pixel dimensions from binary PNG, JPEG, WebP, or GIF headers.
pub fn inspect_image_header(data []u8) !ImageHeader {
	if data.len == 0 {
		return error('image byte buffer is empty')
	}

	// PNG
	if data.len >= 8 && data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4e && data[3] == 0x47
		&& data[4] == 0x0d && data[5] == 0x0a && data[6] == 0x1a && data[7] == 0x0a {
		if data.len < 24 || data[12..16].bytestr() != 'IHDR' {
			return error('truncated PNG header')
		}
		w := read_u32_be(data, 16)
		h := read_u32_be(data, 20)
		if w == 0 || h == 0 {
			return error('PNG dimensions must be positive')
		}
		return ImageHeader{
			format: 'png'
			width: w
			height: h
		}
	}

	// GIF
	if data.len >= 6 && (data[0..6].bytestr() == 'GIF87a' || data[0..6].bytestr() == 'GIF89a') {
		if data.len < 10 {
			return error('truncated GIF header')
		}
		w := read_u16_le(data, 6)
		h := read_u16_le(data, 8)
		if w == 0 || h == 0 {
			return error('GIF dimensions must be positive')
		}
		return ImageHeader{
			format: 'gif'
			width: w
			height: h
		}
	}

	// WebP
	if data.len >= 4 && data[0..4].bytestr() == 'RIFF' {
		if data.len < 16 || data[8..12].bytestr() != 'WEBP' {
			return error('truncated WebP header')
		}
		chunk := data[12..16].bytestr()
		if chunk == 'VP8X' {
			if data.len < 30 {
				return error('truncated WebP VP8X header')
			}
			w := (u32(data[24]) | (u32(data[25]) << 8) | (u32(data[26]) << 16)) + 1
			h := (u32(data[27]) | (u32(data[28]) << 8) | (u32(data[29]) << 16)) + 1
			return ImageHeader{
				format: 'webp'
				width: w
				height: h
			}
		}
		if chunk == 'VP8 ' {
			if data.len < 30 || data[23] != 0x9d || data[24] != 0x01 || data[25] != 0x2a {
				return error('truncated WebP VP8 header')
			}
			w := read_u16_le(data, 26) & 0x3fff
			h := read_u16_le(data, 28) & 0x3fff
			if w == 0 || h == 0 {
				return error('WebP VP8 dimensions must be positive')
			}
			return ImageHeader{
				format: 'webp'
				width: w
				height: h
			}
		}
		if chunk == 'VP8L' {
			if data.len < 25 || data[20] != 0x2f {
				return error('truncated WebP VP8L header')
			}
			bits := read_u32_le(data, 21)
			return ImageHeader{
				format: 'webp'
				width: (bits & 0x3fff) + 1
				height: ((bits >> 14) & 0x3fff) + 1
			}
		}
		return error('unsupported WebP chunk')
	}

	// JPEG
	if data.len >= 2 && data[0] == 0xff && data[1] == 0xd8 {
		mut i := 2
		for i + 1 < data.len {
			if data[i] != 0xff {
				return error('corrupt JPEG marker stream')
			}
			for i < data.len && data[i] == 0xff {
				i++
			}
			if i >= data.len {
				break
			}
			marker := data[i]
			i++
			if marker == 0xd9 || marker == 0xda {
				break
			}
			if (marker >= 0xd0 && marker <= 0xd8) || marker == 0x01 {
				continue
			}
			if i + 2 > data.len {
				return error('truncated JPEG segment')
			}
			seg_len := int(read_u16_be(data, i))
			if seg_len < 2 || i + seg_len > data.len {
				return error('truncated JPEG segment length')
			}
			if marker in [u8(0xc0), 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf] {
				if seg_len < 7 {
					return error('truncated JPEG SOF segment')
				}
				h := read_u16_be(data, i + 3)
				w := read_u16_be(data, i + 5)
				if w == 0 || h == 0 {
					return error('JPEG dimensions must be positive')
				}
				return ImageHeader{
					format: 'jpeg'
					width: w
					height: h
				}
			}
			i += seg_len
		}
		return error('truncated JPEG header without SOF marker')
	}

	return error('unsupported or unrecognized image signature')
}

fn is_private_or_local_host(host string) bool {
	h := host.to_lower().trim_right('.')
	if h == '' || h == 'localhost' || h.ends_with('.local') || h.starts_with('127.')
		|| h.starts_with('10.') || h.starts_with('192.168.') || h.starts_with('169.254.')
		|| h.starts_with('0.') || h == '::1' || h.starts_with('[') || !h.contains('.') {
		return true
	}
	if h.starts_with('172.') {
		parts := h.split('.')
		if parts.len == 4 {
			sec := parts[1].int()
			if sec >= 16 && sec <= 31 {
				return true
			}
		}
	}
	return false
}

// normalize_public_url validates a public HTTP(S) URL and strips tracking parameters and fragments.
pub fn normalize_public_url(raw_url string) !NormalizedUrl {
	trimmed := raw_url.trim_space()
	if trimmed == '' {
		return error('URL must not be empty')
	}
	u := urllib.parse(trimmed) or { return error('invalid URL syntax') }
	scheme := u.scheme.to_lower()
	if scheme != 'http' && scheme != 'https' {
		return error('only http and https URLs are supported')
	}
	host := u.hostname().to_lower()
	has_user := if usr := u.user { usr.username != '' } else { false }
	if host == '' || has_user {
		return error('URL must include a clean public host')
	}
	if is_private_or_local_host(host) {
		return error('private or local hosts are not public web sources')
	}
	port := u.port()
	default_port := port == '' || (scheme == 'http' && port == '80') || (scheme == 'https' && port == '443')
	netloc := if default_port { host } else { '${host}:${port}' }
	path := if u.path == '' { '/' } else { u.path }

	mut kept := []string{}
	if u.raw_query != '' {
		for pair in u.raw_query.split('&') {
			if pair == '' {
				continue
			}
			key := pair.all_before('=').to_lower()
			if key !in tracking_params {
				kept << pair
			}
		}
	}
	clean_query := kept.join('&')
	out := if clean_query == '' {
		'${scheme}://${netloc}${path}'
	} else {
		'${scheme}://${netloc}${path}?${clean_query}'
	}
	return NormalizedUrl{
		url: out
		host: host
	}
}

// classify_match classifies a visual-search candidate result into an explicit verification state.
pub fn classify_match(similarity f64, source_url string, thumbnail_ok bool, http_status int) !AuditedMatch {
	if math.is_nan(similarity) || math.is_inf(similarity, 0) || similarity < 0.0 || similarity > 1.0 {
		return error('similarity must be finite and between 0.0 and 1.0')
	}
	if http_status != 0 && (http_status < 100 || http_status > 599) {
		return error('http_status must be 0 or between 100 and 599')
	}
	trimmed := source_url.trim_space()
	if trimmed == '' {
		if thumbnail_ok {
			return AuditedMatch{
				state: .thumbnail_only
				similarity: similarity
				note: 'no source URL available; thumbnail alone does not verify page context'
			}
		}
		return AuditedMatch{
			state: .unreachable
			similarity: similarity
			note: 'neither thumbnail nor source URL is available'
		}
	}
	norm := normalize_public_url(trimmed)!
	if http_status >= 400 {
		return AuditedMatch{
			state: .unreachable
			similarity: similarity
			normalized_url: norm.url
			host: norm.host
			note: 'source URL returned HTTP ${http_status}'
		}
	}
	if thumbnail_ok {
		return AuditedMatch{
			state: .verifiable
			similarity: similarity
			normalized_url: norm.url
			host: norm.host
			note: 'public source URL available for manual context inspection'
		}
	}
	return AuditedMatch{
		state: .source_only
		similarity: similarity
		normalized_url: norm.url
		host: norm.host
		note: 'thumbnail unavailable; inspect public source URL directly'
	}
}
