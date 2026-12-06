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
import no.entur.tlv.parser.TagLengthPullParser;

/**
 * Tests for {@link TagLengthSerializer}, including round-trips through {@link TagLengthPullParser} and
 * {@link LenientTlvPullParser#parseTagLengthPayload()}.
 */

public class TagLengthSerializerTest {

	@ParameterizedTest
	@CsvSource({
		"01",
		"5A",
		"95",
		"FE",
		"1F01",
		"5F2A",
		"9F02",
		"FF01",
		"FF60",
		"1F8101",
		"9FFF01",
		"DF8101",
		"FF8105",
		"FFFF5A",
		"1FDF8203",
		"DF818003",
		"DF818203",
		"FFFFFF7F"
	})
	public void testValidTagsRoundTrip(String tagHex) {
		int tag = Integer.parseUnsignedInt(tagHex, 16);

		TagLengthSerializer serializer = new TagLengthSerializer();
		serializer.write(tag, 6);

		byte[] encoded = serializer.toByteArray();
		assertArrayEquals(HexFormat.of().parseHex(tagHex + "06"), encoded);

		TagLengthPullParser parser = new TagLengthPullParser(encoded);
		assertEquals(tag, parser.nextTag());
		assertEquals(6, parser.getLength());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());

		// writeTagsToStream also agrees
		parser.setPayload(encoded);
		ByteArrayOutputStream tagsOut = new ByteArrayOutputStream();
		assertEquals(1, parser.writeTagsToStream(tagsOut));
		assertArrayEquals(HexFormat.of().parseHex(tagHex), tagsOut.toByteArray());
		assertFalse(parser.isMalformed());
	}

	@ParameterizedTest
	@ValueSource(strings = {
		"00", "1F", "5F", "9F", "FF",
		"1F00", "9F00", "5A01", "9F81",
		"9F0203", "9F8001", "9F8182",
		"5A818203", "DF018203", "DF808203", "DF810203", "DF818283", "FFFFFFFF"
	})
	public void testInvalidTagsRejectedWithoutMutatingBuffer(String tagHex) {
		int tag = Integer.parseUnsignedInt(tagHex, 16);
		TagLengthSerializer serializer = new TagLengthSerializer();
		serializer.write(0x95, 5);
		int sizeBefore = serializer.size();

		assertThrows(IllegalArgumentException.class, () -> serializer.write(tag, 1));
		assertEquals(sizeBefore, serializer.size());
		assertArrayEquals(HexFormat.of().parseHex("9505"), serializer.toByteArray());
	}

	@ParameterizedTest
	@CsvSource({
		"0, 00",
		"1, 01",
		"127, 7F",
		"128, 8180",
		"129, 8181",
		"255, 81FF",
		"256, 820100",
		"65535, 82FFFF",
		"65536, 83010000",
		"16777215, 83FFFFFF",
		"16777216, 8401000000",
		"2147483647, 847FFFFFFF"
	})
	public void testAllDefiniteFormLengthBoundariesRoundTrip(int declaredLength, String expectedLengthHex) {
		TagLengthSerializer serializer = new TagLengthSerializer();
		serializer.write(0x9F03, declaredLength)
			.write(0x9F1A, 2);

		byte[] encoded = serializer.toByteArray();
		assertArrayEquals(HexFormat.of().parseHex("9F03" + expectedLengthHex + "9F1A02"), encoded);

		TagLengthPullParser parser = new TagLengthPullParser(encoded);
		assertEquals(0x9F03, parser.nextTag());
		assertEquals(declaredLength, parser.getLength());
		assertEquals(0x9F1A, parser.nextTag());
		assertEquals(2, parser.getLength());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testAllEmvTagsRoundTripShortAndLongLengths() {
		List<ITag> tags = getAllEmvTags();
		assertFalse(tags.isEmpty());

		TagLengthSerializer serializer = TagLengthSerializer.newInstance();
		int counter = 0;
		for(ITag iTag : tags) {
			serializer.write(toTag(iTag.getTagBytes()), counter++);
		}

		// Parse directly from backing buffer without copying
		TagLengthPullParser parser = new TagLengthPullParser(serializer.getBuffer(), 0, serializer.size());
		counter = 0;
		for(ITag iTag : tags) {
			assertEquals(toTag(iTag.getTagBytes()), parser.nextTag(), iTag.toString());
			assertEquals(counter++, parser.getLength(), iTag.toString());
		}
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testPaddingFFOptionMatchesParser() {
		TagLengthSerializer serializer = TagLengthSerializer.newInstance();
		assertFalse(serializer.isPaddingFF());

		// EMV default: FF-prefixed tags allowed, writePadding emits 0x00
		serializer.writePadding(1)
			.write(0x9F02, 6)
			.writePadding(2)
			.write(0xFF8105, 32)
			.write(0xFF60, 2)
			.writePadding(1);

		byte[] emvBytes = serializer.toByteArray();
		assertArrayEquals(HexFormat.of().parseHex("00" + "9F0206" + "0000" + "FF810520" + "FF6002" + "00"), emvBytes);

		TagLengthPullParser emvParser = new TagLengthPullParser(emvBytes);
		assertEquals(0x9F02, emvParser.nextTag());
		assertEquals(6, emvParser.getLength());
		assertEquals(0xFF8105, emvParser.nextTag());
		assertEquals(32, emvParser.getLength());
		assertEquals(0xFF60, emvParser.nextTag());
		assertEquals(2, emvParser.getLength());
		assertEquals(-1, emvParser.nextTag());
		assertFalse(emvParser.isMalformed());

		// ISO/IEC 7816-4 mode: FF-prefixed tags rejected, FF in non-first byte still allowed, writePadding emits 0xFF
		serializer.setPaddingFF(true);
		serializer.reset();
		assertTrue(serializer.isPaddingFF());

		assertThrows(IllegalArgumentException.class, () -> serializer.write(0xFF60, 2));
		assertThrows(IllegalArgumentException.class, () -> serializer.write(0xFF8105, 32));
		assertThrows(IllegalArgumentException.class, () -> serializer.write(0xFFFFFF7F, 1));
		assertEquals(0, serializer.size());

		serializer.writePadding(1)
			.write(0x9F02, 6)
			.writePadding(2)
			.write(0x9FFF01, 4)
			.writePadding(1);

		byte[] isoBytes = serializer.toByteArray();
		assertArrayEquals(HexFormat.of().parseHex("FF" + "9F0206" + "FFFF" + "9FFF0104" + "FF"), isoBytes);

		TagLengthPullParser isoParser = new TagLengthPullParser(isoBytes);
		isoParser.setPaddingFF(true);
		assertEquals(0x9F02, isoParser.nextTag());
		assertEquals(6, isoParser.getLength());
		assertEquals(0x9FFF01, isoParser.nextTag());
		assertEquals(4, isoParser.getLength());
		assertEquals(-1, isoParser.nextTag());
		assertFalse(isoParser.isMalformed());

		// paddingFF can be unset again
		serializer.setPaddingFF(false);
		serializer.reset();
		serializer.write(0xFF60, 1);
		assertArrayEquals(HexFormat.of().parseHex("FF6001"), serializer.toByteArray());
	}

	@Test
	public void testEmbeddedInTlvSerializerMatchesParseTagLengthPayload() {
		TagLengthSerializer pdol = new TagLengthSerializer()
			.write(0x9F02, 6)
			.write(0x9F1A, 2)
			.write(0x95, 5)
			.write(0x5F2A, 2);

		TlvSerializer tlv = new TlvSerializer();
		tlv.begin(0xA5)
			.write(0x9F38, pdol)
			.write(0x50, new byte[] { 'T', 'E', 'S', 'T' })
		.end();

		LenientTlvPullParser parser = new LenientTlvPullParser(tlv.getBuffer(), 0, tlv.size());
		LenientTlvPullParser proprietary = parser.parseTagLengthValuePayload(0xA5);
		TagLengthPullParser parsedPdol = proprietary.parseTagLengthPayload(0x9F38);

		assertEquals(0x9F02, parsedPdol.nextTag());
		assertEquals(6, parsedPdol.getLength());
		assertEquals(0x9F1A, parsedPdol.nextTag());
		assertEquals(2, parsedPdol.getLength());
		assertEquals(0x95, parsedPdol.nextTag());
		assertEquals(5, parsedPdol.getLength());
		assertEquals(0x5F2A, parsedPdol.nextTag());
		assertEquals(2, parsedPdol.getLength());
		assertEquals(-1, parsedPdol.nextTag());
		assertFalse(parsedPdol.isMalformed());

		assertEquals(0x50, proprietary.nextTag());
		assertArrayEquals(new byte[] { 'T', 'E', 'S', 'T' }, proprietary.getPayload());
		assertEquals(-1, proprietary.nextTag());
		assertFalse(proprietary.isMalformed());
	}

	@Test
	public void testReuseStreamsRawAndErrorValidation() throws IOException {
		assertThrows(IllegalArgumentException.class, () -> new TagLengthSerializer(-1));

		TagLengthSerializer serializer = new TagLengthSerializer(16);
		byte[] initialBuffer = serializer.getBuffer();

		assertThrows(IllegalArgumentException.class, () -> serializer.write(0x95, -1));
		assertThrows(IllegalArgumentException.class, () -> serializer.writePadding(-1));
		assertThrows(NullPointerException.class, () -> serializer.writeRaw(null));
		assertThrows(NullPointerException.class, () -> serializer.writeRaw(null, 0, 0));
		assertThrows(IndexOutOfBoundsException.class, () -> serializer.writeRaw(new byte[2], 1, 2));
		assertThrows(NullPointerException.class, () -> serializer.writeTo((ByteArrayOutputStream) null));
		assertThrows(NullPointerException.class, () -> serializer.writeTo((OutputStream) null));
		assertEquals(0, serializer.size());

		serializer.write(0x9F02, 6)
			.writeRaw(HexFormat.of().parseHex("9505"))
			.writeRaw(HexFormat.of().parseHex("009A0300"), 1, 2);

		byte[] expected = HexFormat.of().parseHex("9F0206" + "9505" + "9A03");
		assertArrayEquals(expected, serializer.toByteArray());
		assertSame(initialBuffer, serializer.getBuffer());

		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		serializer.writeTo(baos);
		assertArrayEquals(expected, baos.toByteArray());

		ByteArrayOutputStream os = new ByteArrayOutputStream();
		serializer.writeTo((OutputStream) os);
		assertArrayEquals(expected, os.toByteArray());

		serializer.reset();
		assertEquals(0, serializer.size());
		assertArrayEquals(new byte[0], serializer.toByteArray());
		assertSame(initialBuffer, serializer.getBuffer());
	}

	private static List<ITag> getAllEmvTags() {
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
		return tags;
	}

	private static int toTag(byte[] bytes) {
		int tag = bytes[0] & 0xFF;
		for(int i = 1; i < bytes.length; i++) {
			tag = (tag << 8) | (bytes[i] & 0xFF);
		}
		return tag;
	}

}
