package no.entur.tlv.parser;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Reading the current payload as an unsigned byte, int, or long without allocating a byte array.
 */

public class UnsignedPayloadTest {

	// unsigned byte

	@ParameterizedTest
	@CsvSource({
		"00, 0",
		"01, 1",
		"05, 5",
		"7F, 127",
		"80, 128",
		"FE, 254",
		"FF, 255"
	})
	public void testUnsignedByte(String payloadHex, int expected) {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex("8A01" + payloadHex));

		assertEquals(0x8A, parser.nextTag());
		assertEquals(expected, parser.getPayloadAsUnsignedByte());
		// reading does not consume or alter the payload
		assertEquals(expected, parser.getPayloadAsUnsignedByte());
		assertArrayEquals(HexFormat.of().parseHex(payloadHex), parser.getPayload());
		assertFalse(parser.isMalformed());
	}

	@ParameterizedTest
	@ValueSource(strings = {"8A00", "8A020005", "8A020506", "8A03000001"})
	public void testUnsignedByteRejectsLengthOtherThanOne(String hex) {
		LenientTlvPullParser parser = new LenientTlvPullParser(HexFormat.of().parseHex(hex));

		assertEquals(0x8A, parser.nextTag());
		assertEquals(-1, parser.getPayloadAsUnsignedByte());
		assertFalse(parser.isMalformed());
	}

	// unsigned int

	@ParameterizedTest
	@CsvSource({
		"00, 0",
		"01, 1",
		"FF, 255",
		"0105, 261",
		"FFFF, 65535",
		"000024, 36",
		"FFFFFF, 16777215",
		"7FFFFFFF, 2147483647",
		"007FFFFFFF, 2147483647",
		"000000000000, 0",
		"00000000002A, 42"
	})
	public void testUnsignedInt(String payloadHex, int expected) {
		byte[] payload = HexFormat.of().parseHex(payloadHex);
		LenientTlvPullParser parser = new LenientTlvPullParser(tlv(0x93, payload));

		assertEquals(0x93, parser.nextTag());
		assertEquals(expected, parser.getPayloadAsUnsignedInt());
		assertEquals(expected, parser.getPayloadAsUnsignedInt());
		assertArrayEquals(payload, parser.getPayload());
		assertFalse(parser.isMalformed());
	}

	@ParameterizedTest
	@ValueSource(strings = {
		"",
		"80000000",
		"FFFFFFFF",
		"0080000000",
		"0100000000",
		"7FFFFFFF00",
		"0102030405"
	})
	public void testUnsignedIntReturnsMinusOneWhenEmptyOrOverflowing(String payloadHex) {
		byte[] payload = HexFormat.of().parseHex(payloadHex);
		LenientTlvPullParser parser = new LenientTlvPullParser(tlv(0x93, payload));

		assertEquals(0x93, parser.nextTag());
		assertEquals(-1, parser.getPayloadAsUnsignedInt());
		assertFalse(parser.isMalformed());
	}

	// unsigned long

	@ParameterizedTest
	@CsvSource({
		"00, 0",
		"FF, 255",
		"7FFFFFFF, 2147483647",
		"80000000, 2147483648",
		"FFFFFFFF, 4294967295",
		"0100000000, 4294967296",
		"FFFFFFFFFFFFFF, 72057594037927935",
		"7FFFFFFFFFFFFFFF, 9223372036854775807",
		"007FFFFFFFFFFFFFFF, 9223372036854775807",
		"000000000000000000, 0",
		"00000000000000002A, 42"
	})
	public void testUnsignedLong(String payloadHex, long expected) {
		byte[] payload = HexFormat.of().parseHex(payloadHex);
		LenientTlvPullParser parser = new LenientTlvPullParser(tlv(0x93, payload));

		assertEquals(0x93, parser.nextTag());
		assertEquals(expected, parser.getPayloadAsUnsignedLong());
		assertEquals(expected, parser.getPayloadAsUnsignedLong());
		assertArrayEquals(payload, parser.getPayload());
		assertFalse(parser.isMalformed());
	}

	@ParameterizedTest
	@ValueSource(strings = {
		"",
		"8000000000000000",
		"FFFFFFFFFFFFFFFF",
		"008000000000000000",
		"010000000000000000",
		"7FFFFFFFFFFFFFFF00"
	})
	public void testUnsignedLongReturnsMinusOneWhenEmptyOrOverflowing(String payloadHex) {
		byte[] payload = HexFormat.of().parseHex(payloadHex);
		LenientTlvPullParser parser = new LenientTlvPullParser(tlv(0x93, payload));

		assertEquals(0x93, parser.nextTag());
		assertEquals(-1L, parser.getPayloadAsUnsignedLong());
		assertFalse(parser.isMalformed());
	}

	// parser lifecycle and offsets

	@Test
	public void testReturnsMinusOneWhenNoTagIsCurrent() {
		LenientTlvPullParser parser = new LenientTlvPullParser();
		assertNoUnsignedPayload(parser);

		parser.setBuffer(HexFormat.of().parseHex("8A0105"));
		// before first nextTag()
		assertNoUnsignedPayload(parser);

		assertEquals(0x8A, parser.nextTag());
		assertEquals(5, parser.getPayloadAsUnsignedByte());
		assertEquals(5, parser.getPayloadAsUnsignedInt());
		assertEquals(5L, parser.getPayloadAsUnsignedLong());

		// after last tag
		assertEquals(-1, parser.nextTag());
		assertNoUnsignedPayload(parser);

		// after malformed data
		parser.setBuffer(HexFormat.of().parseHex("8A0105" + "5A02AA"));
		assertEquals(0x8A, parser.nextTag());
		assertEquals(5, parser.getPayloadAsUnsignedByte());
		assertEquals(-1, parser.nextTag());
		assertNoUnsignedPayload(parser);

		// after setBuffer resets state
		parser.setBuffer(HexFormat.of().parseHex("8A0105"));
		assertEquals(0x8A, parser.nextTag());
		parser.setBuffer(HexFormat.of().parseHex("8A0107"));
		assertNoUnsignedPayload(parser);
	}

	@Test
	public void testReadsFromSubrangeAndChildParser() {
		// 7A 05 (93 03 00 00 24), 8A 01 05, 7F66 08 (02 02 01 05, 02 02 01 02), wrapped inside leading/trailing bytes
		byte[] buffer = HexFormat.of().parseHex("AAAA" + "7A059303000024" + "8A0105" + "7F66080202010502020102" + "BBBB");
		LenientTlvPullParser parser = new LenientTlvPullParser(buffer, 2, buffer.length - 4);

		assertEquals(0x7A, parser.nextTag());
		LenientTlvPullParser securitySupport = parser.parseTagLengthValuePayload();
		assertEquals(0x93, securitySupport.nextTag());
		assertEquals(0x24, securitySupport.getPayloadAsUnsignedInt());
		assertEquals(0x24L, securitySupport.getPayloadAsUnsignedLong());
		assertEquals(-1, securitySupport.getPayloadAsUnsignedByte());

		assertEquals(0x8A, parser.nextTag());
		assertEquals(0x05, parser.getPayloadAsUnsignedByte());
		assertEquals(0x05, parser.getPayloadAsUnsignedInt());
		assertEquals(0x05L, parser.getPayloadAsUnsignedLong());

		assertEquals(0x7F66, parser.nextTag());
		LenientTlvPullParser extLength = parser.parseTagLengthValuePayload();
		assertEquals(0x02, extLength.nextTag());
		assertEquals(0x0105, extLength.getPayloadAsUnsignedInt());
		assertEquals(0x02, extLength.nextTag());
		assertEquals(0x0102, extLength.getPayloadAsUnsignedInt());
		assertEquals(-1, extLength.nextTag());
		assertNoUnsignedPayload(extLength);
	}

	private static void assertNoUnsignedPayload(LenientTlvPullParser parser) {
		assertEquals(-1, parser.getPayloadAsUnsignedByte());
		assertEquals(-1, parser.getPayloadAsUnsignedInt());
		assertEquals(-1L, parser.getPayloadAsUnsignedLong());
	}

	private static byte[] tlv(int tag, byte[] payload) {
		byte[] bytes = new byte[2 + payload.length];
		bytes[0] = (byte) tag;
		bytes[1] = (byte) payload.length;
		System.arraycopy(payload, 0, bytes, 2, payload.length);
		return bytes;
	}

}
