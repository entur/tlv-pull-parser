package no.entur.tlv.serializer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import com.github.devnied.emvnfccard.iso7816emv.EmvTags;
import com.github.devnied.emvnfccard.iso7816emv.ITag;

import no.entur.tlv.parser.LenientTlvPullParser;
import no.entur.tlv.utils.TlvPrettyPrinter;

/**
 * Tests for {@link TlvSerializer}, including round-trips through {@link LenientTlvPullParser} and
 * {@link TlvPrettyPrinter}.
 */

public class TlvSerializerTest {

	// tag validation and round-trip (1 to 4 bytes, including negative 4-byte ints)

	@ParameterizedTest
	@CsvSource({
		"01",
		"5A",
		"6F",
		"8A",
		"9E",
		"FE",
		"1F01",
		"5F20",
		"7F66",
		"9F02",
		"FF60",
		"1F8101",
		"9F8105",
		"DF8101",
		"FF8105",
		"1F818203",
		"9F818203",
		"DF818003",
		"DF818203",
		"FFFFFF7F"
	})
	public void testValidTagsRoundTrip(String tagHex) {
		int tag = Integer.parseUnsignedInt(tagHex, 16);
		byte[] payload = HexFormat.of().parseHex("CAFE");

		TlvSerializer serializer = new TlvSerializer();
		serializer.write(tag, payload);

		byte[] encoded = serializer.toByteArray();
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
	public void testInvalidTagsRejectedWithoutMutatingBuffer(String tagHex) {
		int tag = Integer.parseUnsignedInt(tagHex, 16);
		TlvSerializer serializer = new TlvSerializer();
		serializer.writeEmpty(0x5A);
		int sizeBefore = serializer.size();

		assertThrows(IllegalArgumentException.class, () -> serializer.writeEmpty(tag));
		assertThrows(IllegalArgumentException.class, () -> serializer.write(tag, new byte[] { 0x01 }));
		assertThrows(IllegalArgumentException.class, () -> serializer.begin(tag));
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedByte(tag, 1));
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedInt(tag, 1));
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedLong(tag, 1L));

		assertEquals(sizeBefore, serializer.size());
		assertEquals(0, serializer.getDepth());
		assertArrayEquals(HexFormat.of().parseHex("5A00"), serializer.toByteArray());
	}

	// FF padding option (EMV vs ISO/IEC 7816-4)

	@Test
	public void testPaddingFFOptionMatchesParser() {
		TlvSerializer serializer = TlvSerializer.newInstance();
		assertFalse(serializer.isPaddingFF());

		// EMV default: FF-prefixed tags allowed, writePadding emits 0x00
		serializer.writePadding(2)
			.write(0xFF60, new byte[] { 0x11 })
			.write(0xFF8105, new byte[] { 0x22 })
			.writePadding(1);

		byte[] emvBytes = serializer.toByteArray();
		assertArrayEquals(HexFormat.of().parseHex("0000" + "FF600111" + "FF81050122" + "00"), emvBytes);

		LenientTlvPullParser emvParser = new LenientTlvPullParser(emvBytes);
		assertEquals(0xFF60, emvParser.nextTag());
		assertArrayEquals(new byte[] { 0x11 }, emvParser.getPayload());
		assertEquals(0xFF8105, emvParser.nextTag());
		assertArrayEquals(new byte[] { 0x22 }, emvParser.getPayload());
		assertEquals(-1, emvParser.nextTag());
		assertFalse(emvParser.isMalformed());

		// ISO/IEC 7816-4 mode: FF-prefixed tags rejected, writePadding emits 0xFF, setting survives reset()
		serializer.setPaddingFF(true);
		serializer.reset();
		assertTrue(serializer.isPaddingFF());

		assertThrows(IllegalArgumentException.class, () -> serializer.write(0xFF60, new byte[] { 0x11 }));
		assertThrows(IllegalArgumentException.class, () -> serializer.write(0xFF8105, new byte[] { 0x22 }));
		assertThrows(IllegalArgumentException.class, () -> serializer.begin(0xFFFFFF7F));
		assertEquals(0, serializer.size());

		serializer.writePadding(2)
			.begin(0x6E)
				.writePadding(1)
				.write(0x5A, new byte[] { 0x33 })
				.writePadding(1)
			.end()
			.writePadding(2);

		byte[] isoBytes = serializer.toByteArray();
		assertArrayEquals(HexFormat.of().parseHex("FFFF" + "6E05" + "FF" + "5A0133" + "FF" + "FFFF"), isoBytes);

		LenientTlvPullParser isoParser = new LenientTlvPullParser(isoBytes);
		isoParser.setPaddingFF(true);
		assertEquals(0x6E, isoParser.nextTag());
		LenientTlvPullParser child = isoParser.parseTagLengthValuePayload();
		assertEquals(0x5A, child.nextTag());
		assertArrayEquals(new byte[] { 0x33 }, child.getPayload());
		assertEquals(-1, child.nextTag());
		assertFalse(child.isMalformed());
		assertEquals(-1, isoParser.nextTag());
		assertFalse(isoParser.isMalformed());
	}

	// definite-form length boundaries (both leaf write and begin/end back-patching)

	@ParameterizedTest
	@CsvSource({
		"0, 00",
		"1, 01",
		"127, 7F",
		"128, 8180",
		"255, 81FF",
		"256, 820100",
		"65535, 82FFFF",
		"65536, 83010000"
	})
	public void testLeafAndConstructedLengthBoundaries(int payloadLength, String expectedLengthHex) {
		byte[] payload = new byte[payloadLength];
		for(int i = 0; i < payloadLength; i++) {
			payload[i] = (byte) (i & 0xFF);
		}

		// leaf write
		TlvSerializer leafSerializer = new TlvSerializer(0);
		leafSerializer.write(0x9F02, payload);
		byte[] leafEncoded = leafSerializer.toByteArray();

		byte[] expectedHeader = HexFormat.of().parseHex("9F02" + expectedLengthHex);
		assertEquals(expectedHeader.length + payloadLength, leafEncoded.length);
		assertArrayEquals(expectedHeader, java.util.Arrays.copyOf(leafEncoded, expectedHeader.length));

		LenientTlvPullParser leafParser = new LenientTlvPullParser(leafEncoded);
		assertEquals(0x9F02, leafParser.nextTag());
		assertArrayEquals(payload, leafParser.getPayload());
		assertEquals(-1, leafParser.nextTag());
		assertFalse(leafParser.isMalformed());

		// begin() / end() back-patching across the same length boundaries
		TlvSerializer nestedSerializer = new TlvSerializer(0);
		nestedSerializer.begin(0x9F02)
			.writeRaw(payload)
			.end();
		assertArrayEquals(leafEncoded, nestedSerializer.toByteArray());
	}

	// nested constructed structures (including multi-level shifts >= 128 bytes and deep nesting > 8)

	@Test
	public void testNestedConstructedWithMultipleLengthShifts() {
		byte[] bigPayload = new byte[200];
		for(int i = 0; i < bigPayload.length; i++) {
			bigPayload[i] = (byte) (0xA0 + (i & 0x0F));
		}

		TlvSerializer serializer = new TlvSerializer();
		serializer.begin(0x6E)
			.begin(0x7A)
				.write(0x5A, bigPayload) // 1 + 2 + 200 = 203 bytes inside 7A -> 7A shifts by 1 (total 206)
			.end()
			.writeUnsignedByte(0x8A, 0x05) // + 3 bytes -> 209 bytes inside 6E -> 6E shifts by 1
		.end();

		byte[] encoded = serializer.toByteArray();
		// 6E 81 D1 (3) + 7A 81 CB (3) + 5A 81 C8 (3) + 200 + 8A 01 05 (3) = 212 bytes
		assertEquals(212, encoded.length);
		assertEquals(0x6E, encoded[0] & 0xFF);
		assertEquals(0x81, encoded[1] & 0xFF);
		assertEquals(209, encoded[2] & 0xFF);

		LenientTlvPullParser root = new LenientTlvPullParser(encoded);
		assertEquals(0x6E, root.nextTag());
		LenientTlvPullParser level1 = root.parseTagLengthValuePayload();
		assertEquals(0x7A, level1.nextTag());
		LenientTlvPullParser level2 = level1.parseTagLengthValuePayload();
		assertEquals(0x5A, level2.nextTag());
		assertArrayEquals(bigPayload, level2.getPayload());
		assertEquals(-1, level2.nextTag());
		assertFalse(level2.isMalformed());

		assertEquals(0x8A, level1.nextTag());
		assertArrayEquals(new byte[] { 0x05 }, level1.getPayload());
		assertEquals(-1, level1.nextTag());
		assertFalse(level1.isMalformed());

		assertEquals(-1, root.nextTag());
		assertFalse(root.isMalformed());
	}

	@Test
	public void testDeepNestingGrowsFrameStack() {
		int levels = 20;
		TlvSerializer serializer = new TlvSerializer();
		for(int i = 0; i < levels; i++) {
			serializer.begin(0x6F);
			assertEquals(i + 1, serializer.getDepth());
		}
		serializer.writeEmpty(0x5A);
		for(int i = levels - 1; i >= 0; i--) {
			serializer.end();
			assertEquals(i, serializer.getDepth());
		}

		LenientTlvPullParser parser = new LenientTlvPullParser(serializer.toByteArray());
		for(int i = 0; i < levels; i++) {
			assertEquals(0x6F, parser.nextTag());
			parser = parser.parseTagLengthValuePayload();
		}
		assertEquals(0x5A, parser.nextTag());
		assertEquals(0, parser.getBufferPayloadLength());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testConstructedApplicationRelatedDataAndPrettyPrinter() {
		TlvSerializer serializer = new TlvSerializer();
		serializer.begin(0x6E)
			.begin(0x7A)
				.writeUnsignedInt(0x93, 0x24, 3)
			.end()
			.writeUnsignedByte(0x8A, 0x05)
			.begin(0x7F66)
				.writeUnsignedInt(0x02, 0x0105, 2)
				.writeUnsignedInt(0x02, 0x0102, 2)
			.end()
		.end();

		byte[] encoded = serializer.toByteArray();
		assertArrayEquals(
			HexFormat.of().parseHex("6E15" + "7A059303000024" + "8A0105" + "7F66080202010502020102"),
			encoded);

		String printed = TlvPrettyPrinter.newBuilder().build().tlv(encoded).toString();
		assertTrue(printed.contains("6E 15"));
		assertTrue(printed.contains("7F 66 08"));
		assertFalse(printed.contains("malformed"));
	}

	// unsigned integer helpers

	@Test
	public void testUnsignedIntegerSerializers() {
		TlvSerializer serializer = new TlvSerializer();
		serializer
			.writeUnsignedByte(0x8A, 0)
			.writeUnsignedByte(0x8A, 255)
			.writeUnsignedInt(0x93, 0)
			.writeUnsignedInt(0x93, 255)
			.writeUnsignedInt(0x93, 256)
			.writeUnsignedInt(0x93, Integer.MAX_VALUE)
			.writeUnsignedInt(0x93, 0, 3)
			.writeUnsignedInt(0x93, 0x24, 3)
			.writeUnsignedInt(0x93, 1, 5)
			.writeUnsignedLong(0x9F02, 0L)
			.writeUnsignedLong(0x9F02, 0xFFFFFFFFL)
			.writeUnsignedLong(0x9F02, Long.MAX_VALUE)
			.writeUnsignedLong(0x9F02, 0xFFFFFFFFL, 4)
			.writeUnsignedLong(0x9F02, 0x1234L, 6);

		assertArrayEquals(HexFormat.of().parseHex(
			"8A0100"
			+ "8A01FF"
			+ "930100"
			+ "9301FF"
			+ "93020100"
			+ "93047FFFFFFF"
			+ "9303000000"
			+ "9303000024"
			+ "93050000000001"
			+ "9F020100"
			+ "9F0204FFFFFFFF"
			+ "9F02087FFFFFFFFFFFFFFF"
			+ "9F0204FFFFFFFF"
			+ "9F0206000000001234"), serializer.toByteArray());
	}

	@Test
	public void testUnsignedIntegerValidationErrors() {
		TlvSerializer serializer = new TlvSerializer();

		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedByte(0x8A, -1));
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedByte(0x8A, 256));

		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedInt(0x93, -1));
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedInt(0x93, -1, 4));
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedInt(0x93, 0, 0));
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedInt(0x93, 0x100, 1));
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedInt(0x93, 0x10000, 2));

		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedLong(0x93, -1L));
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedLong(0x93, -1L, 8));
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedLong(0x93, 0L, 0));
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedLong(0x93, 0x100000000L, 4));

		assertEquals(0, serializer.size());
	}

	// slices, raw bytes, reuse, streams, error states

	@Test
	public void testSliceRawReuseAndStreamOutput() throws IOException {
		byte[] src = HexFormat.of().parseHex("001122334455");

		TlvSerializer serializer = new TlvSerializer(16);
		byte[] initialBuffer = serializer.getBuffer();

		serializer.write(0x5A, src, 2, 3)
			.write(0x5B, src, src.length, 0)
			.writeRaw(HexFormat.of().parseHex("5C01AA"));

		byte[] expected1 = HexFormat.of().parseHex("5A03223344" + "5B00" + "5C01AA");
		assertEquals(expected1.length, serializer.size());
		assertArrayEquals(expected1, serializer.toByteArray());
		assertSame(initialBuffer, serializer.getBuffer());

		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		serializer.writeTo(baos);
		assertArrayEquals(expected1, baos.toByteArray());

		ByteArrayOutputStream os = new ByteArrayOutputStream();
		serializer.writeTo((OutputStream) os);
		assertArrayEquals(expected1, os.toByteArray());

		// reuse backing buffer via reset()
		serializer.reset();
		assertEquals(0, serializer.size());
		assertEquals(0, serializer.getDepth());
		serializer.writeEmpty(0x8A);
		assertArrayEquals(HexFormat.of().parseHex("8A00"), serializer.toByteArray());
		assertSame(initialBuffer, serializer.getBuffer());

		// a payload from the backing buffer (kept from getBuffer() before reset()) is not overwritten by the header
		serializer.reset();
		serializer.write(0x5A, HexFormat.of().parseHex("AABB"));
		byte[] saved = serializer.getBuffer();
		serializer.reset();
		serializer.write(0x6E, saved, 0, 4);
		assertSame(saved, serializer.getBuffer());
		assertArrayEquals(HexFormat.of().parseHex("6E04" + "5A02AABB"), serializer.toByteArray());

		// also for raw bytes
		serializer.reset();
		serializer.write(0x5A, HexFormat.of().parseHex("AABB"));
		serializer.reset();
		serializer.writeRaw(saved, 1, 3);
		assertArrayEquals(HexFormat.of().parseHex("02AABB"), serializer.toByteArray());

		// writeTo on empty serializer writes nothing
		serializer.reset();
		ByteArrayOutputStream emptyOut = new ByteArrayOutputStream();
		serializer.writeTo(emptyOut);
		serializer.writeTo((OutputStream) emptyOut);
		assertEquals(0, emptyOut.size());
	}

	@Test
	public void testBoundsNullAndStateValidation() {
		assertThrows(IllegalArgumentException.class, () -> new TlvSerializer(-1));

		TlvSerializer serializer = new TlvSerializer();
		byte[] bytes = new byte[] { 0x01, 0x02, 0x03 };

		// null checks
		assertThrows(NullPointerException.class, () -> serializer.write(0x5A, (byte[]) null));
		assertThrows(NullPointerException.class, () -> serializer.write(0x5A, (TlvSerializer) null));
		assertThrows(NullPointerException.class, () -> serializer.write(0x5A, (TagLengthSerializer) null));
		assertThrows(NullPointerException.class, () -> serializer.write(0x5A, null, 0, 0));
		assertThrows(NullPointerException.class, () -> serializer.writeRaw(null));
		assertThrows(NullPointerException.class, () -> serializer.writeRaw(null, 0, 0));
		assertThrows(NullPointerException.class, () -> serializer.writeTo((ByteArrayOutputStream) null));
		assertThrows(NullPointerException.class, () -> serializer.writeTo((OutputStream) null));

		// self-write and unclosed child serializer
		assertThrows(IllegalArgumentException.class, () -> serializer.write(0x6E, serializer));
		TlvSerializer unclosedChild = new TlvSerializer().begin(0x70);
		assertThrows(IllegalStateException.class, () -> serializer.write(0x6E, unclosedChild));
		assertEquals(0, serializer.size());

		// negative padding
		assertThrows(IllegalArgumentException.class, () -> serializer.writePadding(-1));

		// out-of-bounds slices (including int overflow)
		assertThrows(IndexOutOfBoundsException.class, () -> serializer.write(0x5A, bytes, -1, 1));
		assertThrows(IndexOutOfBoundsException.class, () -> serializer.write(0x5A, bytes, 0, -1));
		assertThrows(IndexOutOfBoundsException.class, () -> serializer.write(0x5A, bytes, 2, 2));
		assertThrows(IndexOutOfBoundsException.class, () -> serializer.write(0x5A, bytes, 4, 0));
		assertThrows(IndexOutOfBoundsException.class, () -> serializer.write(0x5A, bytes, 1, Integer.MAX_VALUE));
		assertThrows(IndexOutOfBoundsException.class, () -> serializer.writeRaw(bytes, 2, 2));

		// end() with no open tag
		assertThrows(IllegalStateException.class, serializer::end);

		// unclosed begin() blocks output extraction until closed or reset
		serializer.begin(0x6E).writeEmpty(0x5A);
		assertThrows(IllegalStateException.class, serializer::toByteArray);
		assertThrows(IllegalStateException.class, serializer::getBuffer);
		assertThrows(IllegalStateException.class, () -> serializer.writeTo(new ByteArrayOutputStream()));
		assertThrows(IllegalStateException.class, () -> serializer.writeTo((OutputStream) new ByteArrayOutputStream()));

		serializer.reset();
		assertEquals(0, serializer.getDepth());
		assertEquals(0, serializer.size());
		assertArrayEquals(new byte[0], serializer.toByteArray());
	}

	@Test
	public void testWriteChildTlvSerializerAndPaddingFFEdgeCases() {
		TlvSerializer child = new TlvSerializer();
		child.setPaddingFF(true);
		child.writePadding(1)
			.write(0x9FFF01, new byte[] { (byte) 0xFF, (byte) 0xFF }) // FF in tag non-first byte and in payload
			.writePadding(1);

		TlvSerializer parent = new TlvSerializer();
		parent.setPaddingFF(true);
		parent.writePadding(1)
			.write(0x6E, child)
			.writePadding(1);

		byte[] encoded = parent.toByteArray();
		assertArrayEquals(HexFormat.of().parseHex("FF" + "6E08" + "FF" + "9FFF0102FFFF" + "FF" + "FF"), encoded);

		LenientTlvPullParser parser = new LenientTlvPullParser(encoded);
		parser.setPaddingFF(true);
		LenientTlvPullParser parsedChild = parser.parseTagLengthValuePayload(0x6E);
		assertEquals(0x9FFF01, parsedChild.nextTag());
		assertArrayEquals(HexFormat.of().parseHex("FFFF"), parsedChild.getPayload());
		assertEquals(-1, parsedChild.nextTag());
		assertFalse(parsedChild.isMalformed());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());

		TlvPrettyPrinter isoPrettyPrinter = TlvPrettyPrinter.newBuilder().withPaddingFF(true).build();
		String printed = isoPrettyPrinter.tlv(encoded).toString();
		assertFalse(printed.contains(TlvPrettyPrinter.MALFORMED_TAG));
		assertFalse(printed.contains(TlvPrettyPrinter.MALFORMED_LENGTH));

		// paddingFF can be unset again
		parent.setPaddingFF(false);
		parent.reset();
		parent.write(0xFF5A, new byte[] { 0x01 })
			.write(0x6E, new TlvSerializer())
			.write(0x9F38, new TagLengthSerializer());
		assertArrayEquals(HexFormat.of().parseHex("FF5A0101" + "6E00" + "9F3800"), parent.toByteArray());
	}

	@Test
	public void testAllEmvTagsRoundTripThroughParser() {
		List<ITag> tags = new ArrayList<>();
		for(Field field : EmvTags.class.getFields()) {
			if(field.getType() == ITag.class) {
				try {
					tags.add((ITag) field.get(null));
				} catch(IllegalAccessException e) {
					throw new RuntimeException(e);
				}
			}
		}
		assertFalse(tags.isEmpty());

		TlvSerializer serializer = new TlvSerializer();
		for(int i = 0; i < tags.size(); i++) {
			serializer.writeUnsignedInt(toTag(tags.get(i).getTagBytes()), i);
		}

		LenientTlvPullParser parser = new LenientTlvPullParser(serializer.getBuffer(), 0, serializer.size());
		for(int i = 0; i < tags.size(); i++) {
			assertEquals(toTag(tags.get(i).getTagBytes()), parser.nextTag(), tags.get(i).toString());
			byte[] expectedPayload = i <= 0xFF ? new byte[] { (byte) i } : new byte[] { (byte) (i >>> 8), (byte) i };
			assertArrayEquals(expectedPayload, parser.getPayload(), tags.get(i).toString());
		}
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	private static int toTag(byte[] bytes) {
		int tag = bytes[0] & 0xFF;
		for(int i = 1; i < bytes.length; i++) {
			tag = (tag << 8) | (bytes[i] & 0xFF);
		}
		return tag;
	}

}
