package no.entur.tlv.parser;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * 'FF' bytes before, between and after data objects are padding if so set, as in ISO/IEC 7816-4 (section 5.2.2), where
 * 'FF' is not a valid first byte of a tag. By default 'FF' is the first byte of a tag, as in EMV, see {@linkplain PaddingTest}.
 */

public class PaddingFFTest {

	// tag-length-value

	@Test
	public void testTagLengthValueNotPaddingFFByDefault() {
		LenientTlvPullParser parser = new LenientTlvPullParser();

		assertFalse(parser.isPaddingFF());
	}

	@Test
	public void testTagLengthValuePaddingFF() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("FF" + "5A0101" + "FFFF" + "5F240102" + "FF"));
		parser.setPaddingFF(true);

		assertEquals(0x5A, parser.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("01"), parser.getPayload());
		assertEquals(0x5F24, parser.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("02"), parser.getPayload());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValuePadding00AndFF() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("00FF" + "5A0101" + "FF00"));
		parser.setPaddingFF(true);

		assertEquals(0x5A, parser.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("01"), parser.getPayload());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValuePaddingFFOnly() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("FFFF"));
		parser.setPaddingFF(true);

		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValuePaddingFFBeforeWhatWouldBeAThreeByteTag() {
		// without the setting, FF FF 5A is a three byte tag
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("FFFF5A" + "01" + "01"));
		parser.setPaddingFF(true);

		assertEquals(0x5A, parser.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("01"), parser.getPayload());
		assertEquals(-1, parser.nextTag());
	}

	@Test
	public void testTagLengthValuePaddingFFBeforeWhatWouldBeATwoByteTag() {
		// without the setting, FF 5F is a tag with length 01 and payload 02, followed by 6E with an empty payload
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("FF" + "5F0102" + "6E00"));
		parser.setPaddingFF(true);

		assertEquals(0x5F01, parser.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("6E00"), parser.getPayload());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueFFInPayloadIsNotPadding() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A02FFFF"));
		parser.setPaddingFF(true);

		assertEquals(0x5A, parser.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("FFFF"), parser.getPayload());
		assertEquals(-1, parser.nextTag());
	}

	@Test
	public void testTagLengthValueFFInTagIsNotPadding() {
		// FF after the first byte of a tag is part of the tag
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("9FFF01" + "01" + "AA"));
		parser.setPaddingFF(true);

		assertEquals(0x9FFF01, parser.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("AA"), parser.getPayload());
		assertEquals(-1, parser.nextTag());
	}

	@Test
	public void testTagLengthValueTagWithoutLengthAfterPaddingFFIsMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("FF" + "5A"));
		parser.setPaddingFF(true);

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValuePaddingFFIsKeptWhenABufferIsSet() {
		LenientTlvPullParser parser = new LenientTlvPullParser();
		parser.setPaddingFF(true);

		parser.setBuffer(HexFormat.of().parseHex("FF" + "5A0101"));

		assertTrue(parser.isPaddingFF());
		assertEquals(0x5A, parser.nextTag());
	}

	@Test
	public void testTagLengthValuePaddingFFCanBeUnset() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("FF5A" + "01" + "01"));
		parser.setPaddingFF(true);
		parser.setPaddingFF(false);

		assertEquals(0xFF5A, parser.nextTag());
	}

	// child parsers

	@Test
	public void testTagLengthValuePaddingFFInPayload() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("6406" + "FF" + "6E02AABB" + "FF"));
		parser.setPaddingFF(true);

		assertEquals(0x64, parser.nextTag());
		LenientTlvPullParser child = parser.parseTagLengthValuePayload();
		assertTrue(child.isPaddingFF());
		assertEquals(0x6E, child.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("AABB"), child.getPayload());
		assertEquals(-1, child.nextTag());
		assertFalse(child.isMalformed());
	}

	@Test
	public void testTagLengthValuePaddingFFInPayloadOfPayload() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("7007" + "FF" + "6404" + "FF" + "5A01AA"));
		parser.setPaddingFF(true);

		assertEquals(0x70, parser.nextTag());
		LenientTlvPullParser child = parser.parseTagLengthValuePayload();
		assertEquals(0x64, child.nextTag());
		LenientTlvPullParser grandchild = child.parseTagLengthValuePayload();
		assertEquals(0x5A, grandchild.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("AA"), grandchild.getPayload());
	}

	@Test
	public void testTagLengthValuePaddingFFIsSetOnExistingPayloadParsers() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("6403" + "5A01AA"));
		assertEquals(0x64, parser.nextTag());
		LenientTlvPullParser tlv = parser.parseTagLengthValuePayload();
		TagLengthPullParser tl = parser.parseTagLengthPayload();

		parser.setPaddingFF(true);

		assertTrue(tlv.isPaddingFF());
		assertTrue(tl.isPaddingFF());
	}

	@Test
	public void testTagLengthValuePaddingFFIsSetOnPreparedPayloadParsers() {
		LenientTlvPullParser parser = LenientTlvPullParser.newInstance(3);
		parser.setPaddingFF(true);

		parser.setBuffer(HexFormat.of().parseHex("7007" + "FF" + "6404" + "FF" + "5A01AA"));

		assertEquals(0x70, parser.nextTag());
		LenientTlvPullParser child = parser.parseTagLengthValuePayload();
		assertEquals(0x64, child.nextTag());
		LenientTlvPullParser grandchild = child.parseTagLengthValuePayload();
		assertTrue(grandchild.isPaddingFF());
		assertEquals(0x5A, grandchild.nextTag());
	}

	@Test
	public void testTagLengthValueNotPaddingFFInPayloadByDefault() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("6405" + "FF5A" + "01" + "AA" + "00"));

		assertEquals(0x64, parser.nextTag());
		LenientTlvPullParser child = parser.parseTagLengthValuePayload();
		assertFalse(child.isPaddingFF());
		assertEquals(0xFF5A, child.nextTag());
	}

	@Test
	public void testTagLengthPaddingFFInPayload() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("8C05" + "FF" + "9F0206" + "FF"));
		parser.setPaddingFF(true);

		assertEquals(0x8C, parser.nextTag());
		TagLengthPullParser child = parser.parseTagLengthPayload();
		assertTrue(child.isPaddingFF());
		assertEquals(0x9F02, child.nextTag());
		assertEquals(6, child.getLength());
		assertEquals(-1, child.nextTag());
		assertFalse(child.isMalformed());
	}

	// tag-length

	@Test
	public void testTagLengthNotPaddingFFByDefault() {
		TagLengthPullParser parser = new TagLengthPullParser();

		assertFalse(parser.isPaddingFF());
	}

	@Test
	public void testTagLengthPaddingFF() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("FF" + "9F0206" + "FFFF" + "5A08" + "FF"));
		parser.setPaddingFF(true);

		assertEquals(0x9F02, parser.nextTag());
		assertEquals(6, parser.getLength());
		assertEquals(0x5A, parser.nextTag());
		assertEquals(8, parser.getLength());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthPaddingFFIsKeptWhenAPayloadIsSet() {
		TagLengthPullParser parser = new TagLengthPullParser();
		parser.setPaddingFF(true);

		parser.setPayload(HexFormat.of().parseHex("FF" + "5A08"));

		assertEquals(0x5A, parser.nextTag());
	}

	@Test
	public void testTagLengthWriteTagsToStreamPaddingFF() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("FF" + "9F0206" + "FFFF" + "5A08" + "FF"));
		parser.setPaddingFF(true);

		ByteArrayOutputStream bout = new ByteArrayOutputStream();
		assertEquals(2, parser.writeTagsToStream(bout));
		assertArrayEquals(HexFormat.of().parseHex("9F02" + "5A"), bout.toByteArray());
		assertFalse(parser.isMalformed());
	}

}
