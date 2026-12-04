package no.entur.tlv.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * The parsers return -1 both at the end of the data and at malformed data; {@code isMalformed()} tells them apart.
 */

public class MalformedTest {

	// the end of the data, tag-length-value

	@Test
	public void testTagLengthValueWithoutBufferIsNotMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser();

		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueEmptyIsNotMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(new byte[0]);

		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueNotMalformedBeforeTheEnd() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101" + "5F240102"));

		assertFalse(parser.isMalformed());
		assertEquals(0x5A, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueEndIsNotMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101" + "5F240102"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(0x5F24, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueEndAfterEmptyPayloadIsNotMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A00"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueTrailingPaddingIsNotMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101" + "00"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValuePaddingOnlyIsNotMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("0000"));

		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueTagNotFoundIsNotMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101"));

		assertFalse(parser.skipTo(0x9F02));
		assertFalse(parser.isMalformed());
	}

	// malformed, tag-length-value

	@Test
	public void testTagLengthValueTagWithoutLengthIsMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101" + "5A"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueTagWithoutLengthAfterPaddingIsMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("00" + "5A"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueTagWithoutLengthAfterEmptyPayloadIsMalformed() {
		// the length of 64 is 00, and 80 is a tag without a length
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("6400" + "80"));

		assertEquals(0x64, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueCutOffMultiByteTagIsMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("9F81"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueMultiByteTagWithoutLengthIsMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5F24"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueTagOfMoreThanFourBytesIsMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("9F81818101" + "01" + "AA"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueIndefiniteLengthIsMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("70" + "80" + "5A0101" + "0000"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueLongFormLengthWithMoreThanFourBytesIsMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A" + "850000000001" + "AA"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueCutOffLongFormLengthIsMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A" + "8201"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueLengthWhichDoesNotFitInAnIntIsMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A" + "8480000000" + "AA"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueCutOffPayloadIsMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101" + "5A02AA"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueStaysMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A02AA"));

		assertEquals(-1, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueSkipToMalformedIsMalformed() {
		// 9F02 with length 5, but only one byte of payload
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A0101" + "9F0205AA"));

		assertFalse(parser.skipTo(0x9F02));
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthValuePayloadParserOfMalformedIsNull() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A02AA"));

		assertNull(parser.parseTagLengthValuePayload(0x5A));
		assertTrue(parser.isMalformed());
	}

	// resetting, tag-length-value

	@Test
	public void testTagLengthValueNotMalformedAfterSetBuffer() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A02AA"));
		assertEquals(-1, parser.nextTag());

		parser.setBuffer(HexFormat.of().parseHex("5A0101"));

		assertFalse(parser.isMalformed());
		assertEquals(0x5A, parser.nextTag());
	}

	@Test
	public void testTagLengthValueNotMalformedAfterSetResponseApduPayload() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A02AA"));
		assertEquals(-1, parser.nextTag());

		parser.setResponseApduPayload(HexFormat.of().parseHex("5A0101" + "9000"));

		assertFalse(parser.isMalformed());
		assertEquals(0x5A, parser.nextTag());
	}

	// child parsers, tag-length-value

	@Test
	public void testTagLengthValueMalformedPayloadDoesNotMakeTheParentMalformed() {
		// 6E with length 5, but no payload, in the payload of 64
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("6402" + "6E05" + "5A0101"));

		assertEquals(0x64, parser.nextTag());
		LenientTlvPullParser child = parser.parseTagLengthValuePayload();
		assertEquals(-1, child.nextTag());
		assertTrue(child.isMalformed());

		assertEquals(0x5A, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthValueMalformedParentDoesNotMakeThePayloadMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("6403" + "5A0101" + "5A02AA"));

		assertEquals(0x64, parser.nextTag());
		LenientTlvPullParser child = parser.parseTagLengthValuePayload();
		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());

		assertEquals(0x5A, child.nextTag());
		assertEquals(-1, child.nextTag());
		assertFalse(child.isMalformed());
	}

	@Test
	public void testTagLengthValueReusedPayloadParserIsNotMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("6403" + "5A02AA" + "6403" + "5A01AA"));

		assertEquals(0x64, parser.nextTag());
		LenientTlvPullParser child = parser.parseTagLengthValuePayload();
		assertEquals(-1, child.nextTag());
		assertTrue(child.isMalformed());

		assertEquals(0x64, parser.nextTag());
		assertSame(child, parser.parseTagLengthValuePayload());
		assertFalse(child.isMalformed());
		assertEquals(0x5A, child.nextTag());
	}

	@Test
	public void testTagLengthValuePayloadParserIsNotMalformedAfterSetBuffer() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("6403" + "5A02AA"));

		assertEquals(0x64, parser.nextTag());
		LenientTlvPullParser child = parser.parseTagLengthValuePayload();
		assertEquals(-1, child.nextTag());

		parser.setBuffer(HexFormat.of().parseHex("5A0101"));

		assertFalse(child.isMalformed());
	}

	// the end of the data, tag-length

	@Test
	public void testTagLengthEndIsNotMalformed() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("9F0206" + "5A08"));

		assertEquals(0x9F02, parser.nextTag());
		assertEquals(0x5A, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthTrailingPaddingIsNotMalformed() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("5A08" + "00"));

		assertEquals(0x5A, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthWriteTagsToStreamToTheEndIsNotMalformed() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("9F0206" + "5A08"));

		assertEquals(2, parser.writeTagsToStream(new ByteArrayOutputStream()));
		assertFalse(parser.isMalformed());
	}

	// malformed, tag-length

	@Test
	public void testTagLengthTagWithoutLengthIsMalformed() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("9F0206" + "5A"));

		assertEquals(0x9F02, parser.nextTag());
		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthMultiByteTagWithoutLengthIsMalformed() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("9F02"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthTagOfMoreThanFourBytesIsMalformed() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("9F81818101" + "02"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthCutOffLongFormLengthIsMalformed() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("5A" + "8201"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthLengthWhichDoesNotFitInAnIntIsMalformed() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("5A" + "8480000000"));

		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthWriteTagsToStreamToAPairWithoutLengthIsMalformed() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("9F0206" + "5A"));

		assertEquals(1, parser.writeTagsToStream(new ByteArrayOutputStream()));
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTagLengthWriteTagsToStreamToACutOffLongFormLengthIsMalformed() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("9F0206" + "5A8201"));

		assertEquals(1, parser.writeTagsToStream(new ByteArrayOutputStream()));
		assertTrue(parser.isMalformed());
	}

	// resetting, tag-length

	@Test
	public void testTagLengthNotMalformedAfterSetPayload() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("5A"));
		assertEquals(-1, parser.nextTag());

		parser.setPayload(HexFormat.of().parseHex("5A08"));

		assertFalse(parser.isMalformed());
		assertEquals(0x5A, parser.nextTag());
	}

	@Test
	public void testTagLengthReusedPayloadParserIsNotMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("8C01" + "5A" + "8C02" + "5A08"));

		assertEquals(0x8C, parser.nextTag());
		TagLengthPullParser child = parser.parseTagLengthPayload();
		assertEquals(-1, child.nextTag());
		assertTrue(child.isMalformed());

		assertEquals(0x8C, parser.nextTag());
		assertSame(child, parser.parseTagLengthPayload());
		assertFalse(child.isMalformed());
		assertEquals(0x5A, child.nextTag());
	}

}
