package no.entur.tlv.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * getTagOffset() says where the tag which was returned last is in the buffer, or where the malformed data object is.
 */

public class TagOffsetTest {

	// tag-length-value

	@Test
	public void testTagLengthValueFirstTag() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(0, parser.getTagOffset());
	}

	@Test
	public void testTagLengthValueSecondTag() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101" + "9F0201AA"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(0x9F02, parser.nextTag());
		assertEquals(3, parser.getTagOffset());
	}

	@Test
	public void testTagLengthValueTagAfterPadding() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("0000" + "5A0101"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(2, parser.getTagOffset());
	}

	@Test
	public void testTagLengthValueTagAfterPaddingFF() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("FF" + "5A0101"));
		parser.setPaddingFF(true);

		assertEquals(0x5A, parser.nextTag());
		assertEquals(1, parser.getTagOffset());
	}

	@Test
	public void testTagLengthValueBeforeTheFirstTag() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("AAAA" + "5A0101"), 2, 3);

		assertEquals(2, parser.getTagOffset());
	}

	@Test
	public void testTagLengthValueAtTheEnd() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101" + "0000"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertEquals(5, parser.getTagOffset());
	}

	@Test
	public void testTagLengthValueMalformed() {
		// 5F24 without a length
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101" + "00" + "5F24"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
		assertEquals(4, parser.getTagOffset());
	}

	@Test
	public void testTagLengthValueMalformedStays() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101" + "5A02AA"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertEquals(3, parser.getTagOffset());
	}

	@Test
	public void testTagLengthValueInPayload() {
		// the offset is in the buffer, not in the payload
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("7004" + "00" + "5A0101"));

		assertEquals(0x70, parser.nextTag());
		LenientTlvPullParser child = parser.parseTagLengthValuePayload();
		assertEquals(0x5A, child.nextTag());
		assertEquals(3, child.getTagOffset());
	}

	@Test
	public void testTagLengthValueAfterSetBuffer() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101" + "5A02AA"));
		assertEquals(0x5A, parser.nextTag());
		assertEquals(-1, parser.nextTag());

		parser.setBuffer(HexFormat.of().parseHex("9F0201AA"));

		assertEquals(0, parser.getTagOffset());
		assertEquals(0x9F02, parser.nextTag());
		assertEquals(0, parser.getTagOffset());
	}

	// tag-length

	@Test
	public void testTagLengthSecondTag() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("9F0206" + "00" + "5A08"));

		assertEquals(0x9F02, parser.nextTag());
		assertEquals(0, parser.getTagOffset());
		assertEquals(0x5A, parser.nextTag());
		assertEquals(4, parser.getTagOffset());
	}

	@Test
	public void testTagLengthMalformed() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("9F0206" + "5A"));

		assertEquals(0x9F02, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
		assertEquals(3, parser.getTagOffset());
	}

	@Test
	public void testTagLengthReusedPayloadParser() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("8C01" + "5A" + "8C02" + "5A08"));

		assertEquals(0x8C, parser.nextTag());
		TagLengthPullParser child = parser.parseTagLengthPayload();
		assertEquals(-1, child.nextTag());
		assertEquals(2, child.getTagOffset());

		assertEquals(0x8C, parser.nextTag());
		parser.parseTagLengthPayload();
		assertEquals(5, child.getTagOffset());
		assertEquals(0x5A, child.nextTag());
		assertEquals(5, child.getTagOffset());
	}

}
