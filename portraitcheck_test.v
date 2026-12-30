module portraitcheck

fn test_inspect_image_header() {
	png := [u8(0x89), 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, `I`, `H`, `D`, `R`,
		0, 0, 2, 0, 0, 0, 1, 0]
	h := inspect_image_header(png) or { panic(err) }
	assert h.format == 'png'
	assert h.width == 512
	assert h.height == 256

	gif := [u8(`G`), `I`, `F`, `8`, `9`, `a`, 0x40, 0x01, 0xf0, 0x00]
	g := inspect_image_header(gif) or { panic(err) }
	assert g.format == 'gif'
	assert g.width == 320
	assert g.height == 240

	if _ := inspect_image_header([]u8{}) {
		assert false
	}
}

fn test_normalize_and_classify() {
	norm := normalize_public_url('https://EXAMPLE.org:443/p/1?utm_source=demo&id=7#frag') or {
		panic(err)
	}
	assert norm.url == 'https://example.org/p/1?id=7'
	assert norm.host == 'example.org'

	if _ := normalize_public_url('javascript:alert(1)') {
		assert false
	}
	if _ := normalize_public_url('http://127.0.0.1/admin') {
		assert false
	}

	v := classify_match(0.91, 'https://example.org/a?ref=x', true, 200) or { panic(err) }
	assert v.state == .verifiable
	t := classify_match(0.74, '', true, 0) or { panic(err) }
	assert t.state == .thumbnail_only
	u := classify_match(0.62, 'https://example.org/gone', true, 404) or { panic(err) }
	assert u.state == .unreachable
}
