package no.entur.tlv.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Draining remaining elements and checking well-formedness via {@link AbstractTagPullParser#skipToEnd()}.
 */

public class SkipToEndTest {

	// LenientTlvPullParser

	@ParameterizedTest
	@ValueSource(strings = {
		"",
		"00",
		"0000",
		"5A00",
		"5A01AA",
		"005A01AA009F0202123400",
		"DF81820301AA",
		"5A8102AABB"
	})
	public void testTlvWellFormed(String hex) {
		byte[] bytes = HexFormat.of().parseHex(hex);
		LenientTlvPullParser parser = new LenientTlvPullParser(bytes);

		assertTrue(parser.skipToEnd());
		assertFalse(parser.isMalformed());
		assertEquals(bytes.length, parser.getNextTagOffset());
		assertEquals(0, parser.getBufferPayloadLength());
		assertEquals(-1, parser.nextTag());
		// repeated call stays true
		assertTrue(parser.skipToEnd());
	}

	@ParameterizedTest
	@ValueSource(strings = {
		"5A",
		"9F",
		"9F81",
		"9F8182830100",
		"5A02AA",
		"5A8001AA",
		"5A81",
		"5A85000000000100",
		"5A01AA5B02BB",
		"FF"
	})
	public void testTlvMalformed(String hex) {
		byte[] bytes = HexFormat.of().parseHex(hex);
		LenientTlvPullParser parser = new LenientTlvPullParser(bytes);

		assertFalse(parser.skipToEnd());
		assertTrue(parser.isMalformed());
		assertEquals(bytes.length, parser.getNextTagOffset());
		assertEquals(0, parser.getBufferPayloadLength());
		assertEquals(-1, parser.nextTag());
		// repeated call stays false
		assertFalse(parser.skipToEnd());
	}

	@Test
	public void testTlvEmptyDefaultParser() {
		LenientTlvPullParser parser = new LenientTlvPullParser();

		assertTrue(parser.skipToEnd());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTlvRespectsPaddingFF() {
		byte[] bytes = HexFormat.of().parseHex("FF5A01AAFFFF");
		LenientTlvPullParser parser = new LenientTlvPullParser(bytes);
		// EMV default: FF is first byte of a tag
		assertFalse(parser.skipToEnd());
		assertTrue(parser.isMalformed());

		// ISO/IEC 7816-4 mode: FF is padding
		parser.setPaddingFF(true);
		parser.setBuffer(bytes);
		assertTrue(parser.skipToEnd());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTlvAfterPartialConsumptionAndClearPayload() {
		// valid first tag, valid second tag
		LenientTlvPullParser valid = new LenientTlvPullParser(HexFormat.of().parseHex("5A02AABB5B01CC"));
		assertEquals(0x5A, valid.nextTag());
		assertEquals(2, valid.getBufferPayloadLength());
		assertTrue(valid.skipToEnd());
		assertFalse(valid.isMalformed());
		assertEquals(0, valid.getBufferPayloadLength());
		assertEquals(0, valid.getPayload().length);

		// valid first tag, malformed second tag
		LenientTlvPullParser malformedTail = new LenientTlvPullParser(HexFormat.of().parseHex("5A02AABB5B02CC"));
		assertEquals(0x5A, malformedTail.nextTag());
		assertEquals(2, malformedTail.getBufferPayloadLength());
		assertFalse(malformedTail.skipToEnd());
		assertTrue(malformedTail.isMalformed());
		assertEquals(0, malformedTail.getBufferPayloadLength());
	}

	@Test
	public void testTlvWhenAlreadyMalformed() {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("5A02AA"));
		assertEquals(-1, parser.nextTag());
		assertTrue(parser.isMalformed());

		assertFalse(parser.skipToEnd());
		assertTrue(parser.isMalformed());
	}

	@Test
	public void testTlvIsSingleLevelAndIndependentOfChildParser() {
		// 7A 03 (5A 05 AA): outer TLV is well-formed (length 3), inner TLV is truncated
		byte[] bytes = HexFormat.of().parseHex("7A035A05AA");

		// checking only outer level reports true
		LenientTlvPullParser outerOnly = new LenientTlvPullParser(bytes);
		assertTrue(outerOnly.skipToEnd());
		assertFalse(outerOnly.isMalformed());

		// checking child parser reports false without affecting parent
		LenientTlvPullParser parent = new LenientTlvPullParser(bytes);
		assertEquals(0x7A, parent.nextTag());
		LenientTlvPullParser child = parent.parseTagLengthValuePayload();
		assertFalse(child.skipToEnd());
		assertTrue(child.isMalformed());
		assertFalse(parent.isMalformed());
		assertTrue(parent.skipToEnd());
	}

	@Test
	public void testTlvRespectsBufferSubrange() {
		// trailing malformed byte 0x5B lies outside the configured subrange
		byte[] buffer = HexFormat.of().parseHex("FF5A01AA5B");
		LenientTlvPullParser parser = new LenientTlvPullParser(buffer, 1, 3);

		assertTrue(parser.skipToEnd());
		assertFalse(parser.isMalformed());
		assertEquals(4, parser.getNextTagOffset());
	}

	// TagLengthPullParser

	@ParameterizedTest
	@ValueSource(strings = {
		"",
		"0000",
		"5A01",
		"9F02069F03069F1A02",
		"009F020600DF8182030100",
		"5A80",
		"5A8181"
	})
	public void testTagLengthWellFormed(String hex) {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex(hex));

		assertTrue(parser.skipToEnd());
		assertFalse(parser.isMalformed());
		assertEquals(0, parser.getLength());
		assertEquals(-1, parser.nextTag());
		assertTrue(parser.skipToEnd());
	}

	@ParameterizedTest
	@ValueSource(strings = {
		"5A",
		"9F",
		"9F81",
		"9F8182830100",
		"5A81",
		"5A850000000001",
		"9F02069F03",
		"FF"
	})
	public void testTagLengthMalformed(String hex) {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex(hex));

		assertFalse(parser.skipToEnd());
		assertTrue(parser.isMalformed());
		assertEquals(0, parser.getLength());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.skipToEnd());
	}

	@Test
	public void testTagLengthEmptyDefaultParser() {
		TagLengthPullParser parser = new TagLengthPullParser();

		assertTrue(parser.skipToEnd());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testTagLengthRespectsPaddingFFAndChildParser() {
		byte[] dolBytes = HexFormat.of().parseHex("FF9F0206FF");
		TagLengthPullParser tl = new TagLengthPullParser(dolBytes);
		assertFalse(tl.skipToEnd());

		tl.setPaddingFF(true);
		tl.setPayload(dolBytes);
		assertTrue(tl.skipToEnd());
		assertFalse(tl.isMalformed());

		// child TagLengthPullParser via LenientTlvPullParser
		LenientTlvPullParser tlv = new LenientTlvPullParser(HexFormat.of().parseHex("9F38049F02069F"));
		assertEquals(0x9F38, tlv.nextTag());
		TagLengthPullParser child = tlv.parseTagLengthPayload();
		assertFalse(child.skipToEnd());
		assertTrue(child.isMalformed());
		assertFalse(tlv.isMalformed());
		assertTrue(tlv.skipToEnd());
	}

	@Test
	public void testTagLengthAfterPartialConsumptionAndClearLength() {
		TagLengthPullParser parser = new TagLengthPullParser(HexFormat.of().parseHex("9F02069F0306"));
		assertEquals(0x9F02, parser.nextTag());
		assertEquals(6, parser.getLength());

		assertTrue(parser.skipToEnd());
		assertFalse(parser.isMalformed());
		assertEquals(0, parser.getLength());
	}

}
