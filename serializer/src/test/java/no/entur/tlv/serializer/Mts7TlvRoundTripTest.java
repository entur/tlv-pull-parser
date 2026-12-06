package no.entur.tlv.serializer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import no.entur.tlv.parser.LenientTlvPullParser;
import no.entur.tlv.utils.TlvPrettyPrinter;

/**
 * Serialize and parse MTS7 (ISO/IEC 7816-4) BER-TLV structures — File Management Data ({@code 64}) and Application
 * Related Data ({@code 6E}) — verifying exact byte output against recorded MTS7 card data and full round-trip parsing
 * with {@link LenientTlvPullParser} in ISO/IEC 7816-4 mode ({@code paddingFF = true}).
 */

public class Mts7TlvRoundTripTest {

	private static final int FILE_MANAGEMENT_TEMPLATE = 0x64;
	private static final int APPLICATION_RELATED_DATA = 0x6E;
	private static final int APPLICATION_IDENTIFIER = 0x4F;
	private static final int SECURITY_SUPPORT_DATA = 0x7A;
	private static final int DIGITAL_SIGNATURE_COUNTER = 0x93;
	private static final int LIFECYCLE_STATUS_BYTE = 0x8A;
	private static final int EXTENDED_LENGTH_INFORMATION = 0x7F66;
	private static final int MAXIMUM_APDU_LENGTH = 0x02;

	private static final HexFormat HEX = HexFormat.of().withUpperCase();

	// 16-byte MTS7 AID from a recorded card: RID+app (A00000078101) + version (01) + PID (000A) + serial (0000175F96B61D)
	private static final byte[] RECORDED_AID = HEX.parseHex("A0000007810101000A0000175F96B61D");
	private static final String RECORDED_APP_DATA_HEX =
		"6E27"
			+ "4F10" + "A0000007810101000A0000175F96B61D"
			+ "7A05" + "9303" + "000024"
			+ "8A01" + "00"
			+ "7F6608" + "0202" + "0105" + "0202" + "0102";
	private static final String RECORDED_FMD_HEX = "6429" + RECORDED_APP_DATA_HEX;

	@Test
	public void testSerializeAndParseRecordedFileManagementData() {
		TlvSerializer serializer = new TlvSerializer();
		serializer.setPaddingFF(true);

		serializer.begin(FILE_MANAGEMENT_TEMPLATE)
			.begin(APPLICATION_RELATED_DATA)
				.write(APPLICATION_IDENTIFIER, RECORDED_AID)
				.begin(SECURITY_SUPPORT_DATA)
					.writeUnsignedInt(DIGITAL_SIGNATURE_COUNTER, 0x24, 3)
				.end()
				.writeUnsignedByte(LIFECYCLE_STATUS_BYTE, 0x00)
				.begin(EXTENDED_LENGTH_INFORMATION)
					.writeUnsignedInt(MAXIMUM_APDU_LENGTH, 0x0105, 2)
					.writeUnsignedInt(MAXIMUM_APDU_LENGTH, 0x0102, 2)
				.end()
			.end()
		.end();

		byte[] encoded = serializer.toByteArray();
		assertEquals(RECORDED_FMD_HEX, HEX.formatHex(encoded));

		// Parse back using LenientTlvPullParser configured for ISO/IEC 7816-4 (paddingFF = true)
		LenientTlvPullParser parser = new LenientTlvPullParser(encoded);
		parser.setPaddingFF(true);

		LenientTlvPullParser fmd = parser.parseTagLengthValuePayload(FILE_MANAGEMENT_TEMPLATE);
		assertNotNull(fmd);
		assertTrue(fmd.isPaddingFF());

		LenientTlvPullParser appData = fmd.parseTagLengthValuePayload(APPLICATION_RELATED_DATA);
		assertNotNull(appData);
		assertTrue(appData.isPaddingFF());

		assertParsedApplicationRelatedData(appData, RECORDED_AID, 0x01, 0x000A, "0000175F96B61D", 0x24, 0x00, 0x0105, 0x0102);

		assertEquals(-1, fmd.nextTag());
		assertFalse(fmd.isMalformed());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());

		// Pretty-printer in ISO/IEC 7816-4 mode also accepts the output cleanly
		TlvPrettyPrinter printer = TlvPrettyPrinter.newBuilder().withPaddingFF(true).build();
		String printed = printer.tlv(encoded).toString();
		assertFalse(printed.contains(TlvPrettyPrinter.MALFORMED_TAG));
		assertFalse(printed.contains(TlvPrettyPrinter.MALFORMED_LENGTH));
	}

	@Test
	public void testSerializeAndParseGetDataApplicationRelatedDataAndWrapInFmd() {
		// Build 6E once (as returned by GET DATA 00 CA 00 6E)
		TlvSerializer appDataSerializer = new TlvSerializer();
		appDataSerializer.setPaddingFF(true);
		appDataSerializer.begin(APPLICATION_RELATED_DATA)
			.write(APPLICATION_IDENTIFIER, RECORDED_AID)
			.begin(SECURITY_SUPPORT_DATA)
				.writeUnsignedInt(DIGITAL_SIGNATURE_COUNTER, 0x24, 3)
			.end()
			.writeUnsignedByte(LIFECYCLE_STATUS_BYTE, 0x00)
			.begin(EXTENDED_LENGTH_INFORMATION)
				.writeUnsignedInt(MAXIMUM_APDU_LENGTH, 0x0105, 2)
				.writeUnsignedInt(MAXIMUM_APDU_LENGTH, 0x0102, 2)
			.end()
		.end();

		byte[] appDataBytes = appDataSerializer.toByteArray();
		assertEquals(RECORDED_APP_DATA_HEX, HEX.formatHex(appDataBytes));

		// Parse directly as GET DATA response payload
		LenientTlvPullParser getDataParser = new LenientTlvPullParser(appDataBytes);
		getDataParser.setPaddingFF(true);
		LenientTlvPullParser parsedAppData = getDataParser.parseTagLengthValuePayload(APPLICATION_RELATED_DATA);
		assertNotNull(parsedAppData);
		assertParsedApplicationRelatedData(parsedAppData, RECORDED_AID, 0x01, 0x000A, "0000175F96B61D", 0x24, 0x00, 0x0105, 0x0102);
		assertEquals(-1, getDataParser.nextTag());
		assertFalse(getDataParser.isMalformed());

		// Wrap the same buffer in 64 (File Management Data) without intermediate byte[] copy
		TlvSerializer fmdSerializer = new TlvSerializer();
		fmdSerializer.setPaddingFF(true);
		fmdSerializer.write(FILE_MANAGEMENT_TEMPLATE, appDataSerializer);
		assertEquals(RECORDED_FMD_HEX, HEX.formatHex(fmdSerializer.toByteArray()));
	}

	@Test
	public void testSerializeAndParseWithIso7816PaddingFF() {
		TlvSerializer serializer = new TlvSerializer();
		serializer.setPaddingFF(true);

		serializer.writePadding(2)
			.begin(FILE_MANAGEMENT_TEMPLATE)
				.writePadding(1)
				.begin(APPLICATION_RELATED_DATA)
					.writePadding(1)
					.write(APPLICATION_IDENTIFIER, RECORDED_AID)
					.writePadding(2)
					.begin(SECURITY_SUPPORT_DATA)
						.writePadding(1)
						.writeUnsignedInt(DIGITAL_SIGNATURE_COUNTER, 0xFFFFFF, 3)
						.writePadding(1)
					.end()
					.writeUnsignedByte(LIFECYCLE_STATUS_BYTE, 0xFF) // 0xFF payload is data, not padding
					.begin(EXTENDED_LENGTH_INFORMATION)
						.writeUnsignedInt(MAXIMUM_APDU_LENGTH, 0x0400, 2)
						.writePadding(1)
						.writeUnsignedInt(MAXIMUM_APDU_LENGTH, 0xFFFF, 2)
					.end()
					.writePadding(1)
				.end()
				.writePadding(1)
			.end()
			.writePadding(2);

		byte[] encoded = serializer.toByteArray();
		assertEquals((byte) 0xFF, encoded[0]);
		assertEquals((byte) 0xFF, encoded[encoded.length - 1]);

		LenientTlvPullParser parser = new LenientTlvPullParser(encoded);
		parser.setPaddingFF(true);

		LenientTlvPullParser fmd = parser.parseTagLengthValuePayload(FILE_MANAGEMENT_TEMPLATE);
		assertNotNull(fmd);
		LenientTlvPullParser appData = fmd.parseTagLengthValuePayload(APPLICATION_RELATED_DATA);
		assertNotNull(appData);

		assertParsedApplicationRelatedData(appData, RECORDED_AID, 0x01, 0x000A, "0000175F96B61D", 0xFFFFFF, 0xFF, 0x0400, 0xFFFF);
		assertEquals(-1, fmd.nextTag());
		assertFalse(fmd.isMalformed());
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());

		// FF-prefixed tags are rejected in MTS7 ISO/IEC 7816-4 mode
		assertThrows(IllegalArgumentException.class, () -> serializer.writeUnsignedByte(0xFF60, 0x01));
	}

	@ParameterizedTest
	@ValueSource(ints = { 0x00, 0x03, 0x05, 0x0C, 0xFF })
	public void testLifecycleStatusesAndMinimalStructures(int lifecycleStatus) {
		TlvSerializer serializer = new TlvSerializer();
		serializer.setPaddingFF(true);

		// Minimal 64 -> 6E -> 4F + 8A
		serializer.begin(FILE_MANAGEMENT_TEMPLATE)
			.begin(APPLICATION_RELATED_DATA)
				.write(APPLICATION_IDENTIFIER, RECORDED_AID)
				.writeUnsignedByte(LIFECYCLE_STATUS_BYTE, lifecycleStatus)
			.end()
		.end();

		LenientTlvPullParser parser = new LenientTlvPullParser(serializer.getBuffer(), 0, serializer.size());
		parser.setPaddingFF(true);

		LenientTlvPullParser appData = parser.parseTagLengthValuePayload(FILE_MANAGEMENT_TEMPLATE)
			.parseTagLengthValuePayload(APPLICATION_RELATED_DATA);

		assertEquals(APPLICATION_IDENTIFIER, appData.nextTag());
		assertArrayEquals(RECORDED_AID, appData.getPayload());
		assertEquals(LIFECYCLE_STATUS_BYTE, appData.nextTag());
		assertEquals(1, appData.getBufferPayloadLength());
		assertEquals(lifecycleStatus, appData.getBuffer()[appData.getBufferPayloadOffset()] & 0xFF);
		assertEquals(-1, appData.nextTag());
		assertFalse(appData.isMalformed());
	}

	@Test
	public void testOptionalAndEmptyMts7Templates() {
		TlvSerializer serializer = new TlvSerializer();
		serializer.setPaddingFF(true);

		// AID only inside 6E
		serializer.begin(APPLICATION_RELATED_DATA)
			.write(APPLICATION_IDENTIFIER, RECORDED_AID)
		.end();
		assertEquals("6E124F10A0000007810101000A0000175F96B61D", HEX.formatHex(serializer.toByteArray()));

		// Empty 64 and empty 6E
		serializer.reset();
		serializer.writeEmpty(FILE_MANAGEMENT_TEMPLATE);
		assertEquals("6400", HEX.formatHex(serializer.toByteArray()));

		serializer.reset();
		serializer.begin(APPLICATION_RELATED_DATA).end();
		assertEquals("6E00", HEX.formatHex(serializer.toByteArray()));

		// Empty lifecycle status (8A 00) inside 64 -> 6E
		serializer.reset();
		serializer.begin(FILE_MANAGEMENT_TEMPLATE)
			.begin(APPLICATION_RELATED_DATA)
				.writeEmpty(LIFECYCLE_STATUS_BYTE)
			.end()
		.end();
		assertEquals("64046E028A00", HEX.formatHex(serializer.toByteArray()));

		LenientTlvPullParser parser = new LenientTlvPullParser(serializer.getBuffer(), 0, serializer.size());
		parser.setPaddingFF(true);
		LenientTlvPullParser appData = parser.parseTagLengthValuePayload(FILE_MANAGEMENT_TEMPLATE)
			.parseTagLengthValuePayload(APPLICATION_RELATED_DATA);
		assertEquals(LIFECYCLE_STATUS_BYTE, appData.nextTag());
		assertEquals(0, appData.getBufferPayloadLength());
		assertEquals(-1, appData.nextTag());
		assertFalse(appData.isMalformed());
	}

	private static void assertParsedApplicationRelatedData(
			LenientTlvPullParser appData,
			byte[] expectedAid,
			int expectedVersion,
			int expectedPid,
			String expectedSerialHex,
			int expectedSignatureCounter,
			int expectedLifecycleStatus,
			int expectedMaxCommandLength,
			int expectedMaxResponseLength) {
		assertEquals(APPLICATION_IDENTIFIER, appData.nextTag());
		byte[] aid = appData.getPayload();
		assertArrayEquals(expectedAid, aid);
		assertEquals(expectedVersion, aid[6] & 0xFF);
		assertEquals(expectedPid, ((aid[7] & 0xFF) << 8) | (aid[8] & 0xFF));
		assertEquals(expectedSerialHex, HEX.formatHex(aid, 9, 16));

		assertEquals(SECURITY_SUPPORT_DATA, appData.nextTag());
		LenientTlvPullParser securitySupport = appData.parseTagLengthValuePayload();
		assertEquals(DIGITAL_SIGNATURE_COUNTER, securitySupport.nextTag());
		assertEquals(3, securitySupport.getBufferPayloadLength());
		assertEquals(expectedSignatureCounter, readUnsignedInt(securitySupport));
		assertEquals(-1, securitySupport.nextTag());
		assertFalse(securitySupport.isMalformed());

		assertEquals(LIFECYCLE_STATUS_BYTE, appData.nextTag());
		assertEquals(1, appData.getBufferPayloadLength());
		assertEquals(expectedLifecycleStatus, appData.getBuffer()[appData.getBufferPayloadOffset()] & 0xFF);

		assertEquals(EXTENDED_LENGTH_INFORMATION, appData.nextTag());
		LenientTlvPullParser extLength = appData.parseTagLengthValuePayload();
		assertEquals(MAXIMUM_APDU_LENGTH, extLength.nextTag());
		assertEquals(2, extLength.getBufferPayloadLength());
		assertEquals(expectedMaxCommandLength, readUnsignedInt(extLength));
		assertEquals(MAXIMUM_APDU_LENGTH, extLength.nextTag());
		assertEquals(2, extLength.getBufferPayloadLength());
		assertEquals(expectedMaxResponseLength, readUnsignedInt(extLength));
		assertEquals(-1, extLength.nextTag());
		assertFalse(extLength.isMalformed());

		assertEquals(-1, appData.nextTag());
		assertFalse(appData.isMalformed());
	}

	private static int readUnsignedInt(LenientTlvPullParser parser) {
		byte[] buf = parser.getBuffer();
		int off = parser.getBufferPayloadOffset();
		int len = parser.getBufferPayloadLength();
		int value = 0;
		for(int i = 0; i < len; i++) {
			value = (value << 8) | (buf[off + i] & 0xFF);
		}
		return value;
	}

}
