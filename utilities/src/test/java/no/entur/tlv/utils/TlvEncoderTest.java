package no.entur.tlv.utils;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import no.entur.tlv.parser.LenientTlvPullParser;
import no.entur.tlv.parser.TagLengthPullParser;

/**
 * Encoding BER-TLV data objects and tag-length headers with {@link TlvEncoder}, including round-trips through
 * {@link LenientTlvPullParser}, {@link TagLengthPullParser}, and {@link TlvPrettyPrinter}.
 */

public class TlvEncoderTest {

	// tag validation and encoding (1 to 4 bytes, including negative 4-byte ints)

	@ParameterizedTest
	@CsvSource({
		"01, 1",
		"5A, 1",
		"6F, 1",
		"8A, 1",
		"9E, 1",
		"FE, 1",
		"1F01, 2",
		"5F20, 2",
		"7F66, 2",
		"9F02, 2",
		"FF60, 2",
		"1F8101, 3",
		"9F8105, 3",
		"DF8101, 3",
		"FF8105, 3",
		"1F818203, 4",
		"9F818203, 4",
		"DF818003, 4",
		"DF818203, 4",
		"FFFFFF7F, 4"
	})
	public void testValidTagsRoundTrip(String tagHex, int expectedTagSize) {
		int tag = Integer.parseUnsignedInt(tagHex, 16);
		byte[] payload = HexFormat.of().parseHex("CAFE");

		assertEquals(expectedTagSize, TlvEncoder.encodedTagLength(tag));

		byte[] encoded = TlvEncoder.encode(tag, payload);
		assertArrayEquals(HexFormat.of().parseHex(tagHex + "02CAFE"), encoded);

		LenientTlvPullParser parser = new LenientTlvPullParser(encoded);
		assertEquals(tag, parser.nextTag());
		assertArrayEquals(payload, parser.getPayload());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@ParameterizedTest
	@ValueSource(strings = {
		"00",        // padding, not a tag
		"1F",        // 1-byte tag claiming subsequent bytes
		"5F",        // 1-byte tag claiming subsequent bytes
		"7F",        // 1-byte tag claiming subsequent bytes
		"9F",        // 1-byte tag claiming subsequent bytes
		"DF",        // 1-byte tag claiming subsequent bytes
		"FF",        // 1-byte tag claiming subsequent bytes
		"1F00",      // 2-byte tag with zero bits 7-1 in second byte
		"9F00",      // 2-byte tag with zero bits 7-1 in second byte
		"5A01",      // 2-byte tag whose first byte does not have low 5 bits set
		"0100",      // 2-byte tag whose first byte does not have low 5 bits set
		"9F81",      // 2-byte tag whose last byte has continuation bit set
		"9F0203",    // 3-byte tag whose middle byte lacks continuation bit
		"9F8001",    // 3-byte tag with zero bits 7-1 in second byte
		"9F8182",    // 3-byte tag whose last byte has continuation bit set
		"5A818203",  // 4-byte tag whose first byte does not have low 5 bits set
		"DF018203",  // 4-byte tag whose 2nd byte lacks continuation bit
		"DF808203",  // 4-byte tag with zero bits 7-1 in second byte
		"DF810203",  // 4-byte tag whose 3rd byte lacks continuation bit
		"DF818283",  // 4-byte tag whose last byte has continuation bit set
		"FFFFFFFF"   // -1 sentinel / continuation bit set on last byte
	})
	public void testInvalidTagsRejected(String tagHex) {
		int tag = Integer.parseUnsignedInt(tagHex, 16);

		assertThrows(IllegalArgumentException.class, () -> TlvEncoder.encodedTagLength(tag));
		assertThrows(IllegalArgumentException.class, () -> TlvEncoder.encode(tag));
		assertThrows(IllegalArgumentException.class, () -> TlvEncoder.encode(tag, new byte[] { 0x01 }));
		assertThrows(IllegalArgumentException.class, () -> TlvEncoder.encode(tag, new byte[] { 0x01 }, new byte[] { 0x02 }));
	}

	// definite-form length encoding boundaries

	@ParameterizedTest
	@CsvSource({
		"0, 1, 00",
		"1, 1, 01",
		"127, 1, 7F",
		"128, 2, 8180",
		"255, 2, 81FF",
		"256, 3, 820100",
		"65535, 3, 82FFFF",
		"65536, 4, 83010000",
		"16777215, 4, 83FFFFFF",
		"16777216, 5, 8401000000",
		"2147483647, 5, 847FFFFFFF"
	})
	public void testEncodedLengthSizeAndHeaderBytes(int length, int expectedSize, String expectedLengthHex) throws IOException {
		assertEquals(expectedSize, TlvEncoder.encodedLengthSize(length));

		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		TlvEncoder.writeTagLength(baos, 0x5A, length);
		byte[] expected = HexFormat.of().parseHex("5A" + expectedLengthHex);
		assertArrayEquals(expected, baos.toByteArray());

		ByteArrayOutputStream os = new ByteArrayOutputStream();
		TlvEncoder.writeTagLength((OutputStream) os, 0x5A, length);
		assertArrayEquals(expected, os.toByteArray());

		// TagLengthPullParser parses every definite-form header back to the exact length
		TagLengthPullParser tlParser = new TagLengthPullParser(expected);
		assertEquals(0x5A, tlParser.nextTag());
		assertEquals(length, tlParser.getLength());
		assertEquals(-1, tlParser.nextTag());
		assertFalse(tlParser.isMalformed());
	}

	@ParameterizedTest
	@ValueSource(ints = { 0, 1, 127, 128, 255, 256, 65535, 65536 })
	public void testPayloadLengthRoundTrip(int length) {
		byte[] payload = new byte[length];
		for(int i = 0; i < length; i++) {
			payload[i] = (byte) (i & 0xFF);
		}

		byte[] encoded = TlvEncoder.encode(0x9F02, payload);
		assertEquals(2 + TlvEncoder.encodedLengthSize(length) + length, encoded.length);

		LenientTlvPullParser parser = new LenientTlvPullParser(encoded);
		assertEquals(0x9F02, parser.nextTag());
		assertEquals(length, parser.getBufferPayloadLength());
		assertArrayEquals(payload, parser.getPayload());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testNegativeLengthRejected() {
		assertThrows(IllegalArgumentException.class, () -> TlvEncoder.encodedLengthSize(-1));
		assertThrows(IllegalArgumentException.class, () -> TlvEncoder.encodedLengthSize(Integer.MIN_VALUE));

		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		assertThrows(IllegalArgumentException.class, () -> TlvEncoder.writeTagLength(baos, 0x5A, -1));
		assertEquals(0, baos.size());

		ByteArrayOutputStream os = new ByteArrayOutputStream();
		assertThrows(IllegalArgumentException.class, () -> TlvEncoder.writeTagLength((OutputStream) os, 0x5A, -1));
		assertEquals(0, os.size());
	}

	// encode overloads: empty, slice, nested varargs

	@Test
	public void testEncodeEmptyAndSlice() {
		assertArrayEquals(HexFormat.of().parseHex("5A00"), TlvEncoder.encode(0x5A));
		assertArrayEquals(HexFormat.of().parseHex("9F0200"), TlvEncoder.encode(0x9F02, new byte[0]));

		byte[] source = HexFormat.of().parseHex("001122334455");
		assertArrayEquals(HexFormat.of().parseHex("5A03223344"), TlvEncoder.encode(0x5A, source, 2, 3));
		assertArrayEquals(HexFormat.of().parseHex("5A00"), TlvEncoder.encode(0x5A, source, source.length, 0));
	}

	@Test
	public void testEncodeConstructedVarargsAndPrettyPrinter() {
		// ISO 7816-4 / MTS7-style Application Related Data (6E) containing 7A -> 93 and 7F66 -> (02, 02)
		byte[] encoded = TlvEncoder.encode(0x6E,
			TlvEncoder.encode(0x7A, TlvEncoder.encode(0x93, HexFormat.of().parseHex("000024"))),
			TlvEncoder.encode(0x8A, new byte[] { 0x05 }),
			TlvEncoder.encode(0x7F66,
				TlvEncoder.encode(0x02, HexFormat.of().parseHex("0105")),
				TlvEncoder.encode(0x02, HexFormat.of().parseHex("0102"))));

		assertArrayEquals(
			HexFormat.of().parseHex("6E15" + "7A059303000024" + "8A0105" + "7F66080202010502020102"),
			encoded);

		// verify round-trip through LenientTlvPullParser
		LenientTlvPullParser root = new LenientTlvPullParser(encoded);
		assertEquals(0x6E, root.nextTag());
		LenientTlvPullParser ard = root.parseTagLengthValuePayload();
		assertEquals(0x7A, ard.nextTag());
		LenientTlvPullParser sec = ard.parseTagLengthValuePayload();
		assertEquals(0x93, sec.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("000024"), sec.getPayload());
		assertEquals(-1, sec.nextTag());
		assertFalse(sec.isMalformed());

		assertEquals(0x8A, ard.nextTag());
		assertArrayEquals(new byte[] { 0x05 }, ard.getPayload());

		assertEquals(0x7F66, ard.nextTag());
		LenientTlvPullParser ext = ard.parseTagLengthValuePayload();
		assertEquals(0x02, ext.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("0105"), ext.getPayload());
		assertEquals(0x02, ext.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("0102"), ext.getPayload());
		assertEquals(-1, ext.nextTag());
		assertFalse(ext.isMalformed());

		assertEquals(-1, ard.nextTag());
		assertFalse(ard.isMalformed());
		assertEquals(-1, root.nextTag());
		assertFalse(root.isMalformed());

		// verify TlvPrettyPrinter formats it cleanly without errors
		String printed = TlvPrettyPrinter.newBuilder().build().tlv(encoded).toString();
		assertTrue(printed.contains("6E 15"));
		assertTrue(printed.contains("7F 66 08"));
		assertFalse(printed.contains("malformed"));

		// varargs with zero elements produces empty TLV
		assertArrayEquals(HexFormat.of().parseHex("6E00"), TlvEncoder.encode(0x6E, new byte[0][]));
	}

	// stream write overloads and atomic validation

	@Test
	public void testWriteToStreamsAndTagLengthList() throws IOException {
		byte[] source = HexFormat.of().parseHex("AABBCCDDEE");

		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		TlvEncoder.write(baos, 0x5A, new byte[] { 0x01, 0x02 });
		TlvEncoder.write(baos, 0x9F02, source, 1, 3);
		TlvEncoder.write(baos, 0xDF818203, new byte[0]);

		ByteArrayOutputStream os = new ByteArrayOutputStream();
		OutputStream genericOut = os;
		TlvEncoder.write(genericOut, 0x5A, new byte[] { 0x01, 0x02 });
		TlvEncoder.write(genericOut, 0x9F02, source, 1, 3);
		TlvEncoder.write(genericOut, 0xDF818203, new byte[0]);

		byte[] expected = HexFormat.of().parseHex("5A020102" + "9F0203BBCCDD" + "DF81820300");
		assertArrayEquals(expected, baos.toByteArray());
		assertArrayEquals(expected, os.toByteArray());

		// tag-length headers via writeTagLength (lengths 0..127 also match single-byte EMV DOL entries)
		ByteArrayOutputStream dol = new ByteArrayOutputStream();
		TlvEncoder.writeTagLength(dol, 0x9F02, 6);
		TlvEncoder.writeTagLength(dol, 0x9F03, 6);
		TlvEncoder.writeTagLength(dol, 0x9F1A, 2);

		TagLengthPullParser tl = new TagLengthPullParser(dol.toByteArray());
		assertEquals(0x9F02, tl.nextTag());
		assertEquals(6, tl.getLength());
		assertEquals(0x9F03, tl.nextTag());
		assertEquals(6, tl.getLength());
		assertEquals(0x9F1A, tl.nextTag());
		assertEquals(2, tl.getLength());
		assertEquals(-1, tl.nextTag());
		assertFalse(tl.isMalformed());
	}

	@Test
	public void testValidationErrorsWriteNothingAndCheckBounds() {
		byte[] bytes = new byte[] { 0x01, 0x02, 0x03 };

		// null arguments
		assertThrows(NullPointerException.class, () -> TlvEncoder.encode(0x5A, (byte[]) null));
		assertThrows(NullPointerException.class, () -> TlvEncoder.encode(0x5A, null, 0, 0));
		assertThrows(NullPointerException.class, () -> TlvEncoder.encode(0x5A, (byte[][]) null));
		assertThrows(NullPointerException.class, () -> TlvEncoder.encode(0x5A, bytes, null));
		assertThrows(NullPointerException.class, () -> TlvEncoder.write((ByteArrayOutputStream) null, 0x5A, bytes));
		assertThrows(NullPointerException.class, () -> TlvEncoder.write((OutputStream) null, 0x5A, bytes));
		assertThrows(NullPointerException.class, () -> TlvEncoder.writeTagLength((ByteArrayOutputStream) null, 0x5A, 1));
		assertThrows(NullPointerException.class, () -> TlvEncoder.writeTagLength((OutputStream) null, 0x5A, 1));

		// out-of-bounds slices (including int-overflow offset + length)
		assertThrows(IndexOutOfBoundsException.class, () -> TlvEncoder.encode(0x5A, bytes, -1, 1));
		assertThrows(IndexOutOfBoundsException.class, () -> TlvEncoder.encode(0x5A, bytes, 0, -1));
		assertThrows(IndexOutOfBoundsException.class, () -> TlvEncoder.encode(0x5A, bytes, 2, 2));
		assertThrows(IndexOutOfBoundsException.class, () -> TlvEncoder.encode(0x5A, bytes, 4, 0));
		assertThrows(IndexOutOfBoundsException.class, () -> TlvEncoder.encode(0x5A, bytes, 1, Integer.MAX_VALUE));
		assertThrows(IndexOutOfBoundsException.class, () -> TlvEncoder.encode(0x5A, bytes, Integer.MAX_VALUE, 1));

		// atomic validation: invalid tag or bad bounds must not write partial bytes to stream
		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		assertThrows(IllegalArgumentException.class, () -> TlvEncoder.write(baos, 0x9F, bytes));
		assertThrows(IndexOutOfBoundsException.class, () -> TlvEncoder.write(baos, 0x5A, bytes, 2, 5));
		assertEquals(0, baos.size());

		ByteArrayOutputStream os = new ByteArrayOutputStream();
		assertThrows(IllegalArgumentException.class, () -> TlvEncoder.write((OutputStream) os, 0x9F, bytes));
		assertThrows(IndexOutOfBoundsException.class, () -> TlvEncoder.write((OutputStream) os, 0x5A, bytes, 2, 5));
		assertEquals(0, os.size());
	}

}
