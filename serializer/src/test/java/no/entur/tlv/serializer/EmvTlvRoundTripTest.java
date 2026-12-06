package no.entur.tlv.serializer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

import no.entur.tlv.parser.LenientTlvPullParser;
import no.entur.tlv.parser.TagLengthPullParser;
import no.entur.tlv.utils.TlvPrettyPrinter;

/**
 * Serialize and parse realistic EMV contact/contactless TLV structures — PPSE directory, Application FCI with PDOL, GET
 * PROCESSING OPTIONS, READ RECORD (including CDOL1/CDOL2 and >127-byte certificates), GENERATE AC, and EMV contactless
 * kernel {@code FF}-prefixed tags — verifying full round-trips with {@link LenientTlvPullParser} and
 * {@link TagLengthPullParser}.
 */

public class EmvTlvRoundTripTest {

	private static final HexFormat HEX = HexFormat.of().withUpperCase();
	private static final TlvPrettyPrinter PRETTY_PRINTER = TlvPrettyPrinter.newBuilder().build();

	@Test
	public void testSerializeAndParsePpseSelectResponse() {
		byte[] ppseName = "2PAY.SYS.DDF01".getBytes(StandardCharsets.US_ASCII);
		byte[] visaAid = HEX.parseHex("A0000000031010");
		byte[] bankaxeptAid = HEX.parseHex("D5780000021010");

		TlvSerializer serializer = new TlvSerializer();
		serializer.begin(0x6F)
			.write(0x84, ppseName)
			.begin(0xA5)
				.begin(0xBF0C)
					.begin(0x61)
						.write(0x4F, visaAid)
						.write(0x50, "Visa Debit".getBytes(StandardCharsets.US_ASCII))
						.writeUnsignedByte(0x87, 0x02)
					.end()
					.begin(0x61)
						.write(0x4F, bankaxeptAid)
						.write(0x50, "BankAxept".getBytes(StandardCharsets.US_ASCII))
						.writeUnsignedByte(0x87, 0x01)
					.end()
				.end()
			.end()
		.end();

		byte[] encoded = serializer.toByteArray();
		assertCleanPrettyPrint(encoded);

		LenientTlvPullParser parser = new LenientTlvPullParser(encoded);
		LenientTlvPullParser fci = parser.parseTagLengthValuePayload(0x6F);
		assertNotNull(fci);

		assertEquals(0x84, fci.nextTag());
		assertEquals("2PAY.SYS.DDF01", new String(fci.getPayload(), StandardCharsets.US_ASCII));

		LenientTlvPullParser discretionary = fci.parseTagLengthValuePayload(0xA5)
			.parseTagLengthValuePayload(0xBF0C);
		assertNotNull(discretionary);

		List<String> entries = new ArrayList<>();
		while(discretionary.skipTo(0x61)) {
			LenientTlvPullParser entry = discretionary.parseTagLengthValuePayload();
			String aid = null;
			String label = null;
			int priority = -1;
			int tag;
			while((tag = entry.nextTag()) != -1) {
				if(tag == 0x4F) {
					aid = HEX.formatHex(entry.getPayload());
				} else if(tag == 0x50) {
					label = new String(entry.getPayload(), StandardCharsets.US_ASCII);
				} else if(tag == 0x87) {
					priority = entry.getBuffer()[entry.getBufferPayloadOffset()] & 0xFF;
				}
			}
			assertFalse(entry.isMalformed());
			entries.add(aid + ":" + label + ":" + priority);
		}
		assertFalse(discretionary.isMalformed());
		assertEquals(List.of("A0000000031010:Visa Debit:2", "D5780000021010:BankAxept:1"), entries);
		assertEquals(-1, parser.nextTag());
		assertFalse(parser.isMalformed());
	}

	@Test
	public void testSerializeAndParseApplicationSelectFciWithPdol() {
		byte[] bankaxeptAid = HEX.parseHex("D5780000021010");

		TagLengthSerializer pdol = new TagLengthSerializer()
			.write(0x9F59, 3)
			.write(0x9F5A, 1)
			.write(0x9F02, 6)
			.write(0x9F1A, 2)
			.write(0x5F2A, 2)
			.write(0x9F37, 4)
			.write(0x9F58, 1);

		TlvSerializer serializer = new TlvSerializer();
		serializer.begin(0x6F)
			.write(0x84, bankaxeptAid)
			.begin(0xA5)
				.write(0x50, "BankAxept".getBytes(StandardCharsets.US_ASCII))
				.writeUnsignedByte(0x87, 0x01)
				.write(0x9F38, pdol)
				.write(0x5F2D, "noen".getBytes(StandardCharsets.US_ASCII))
			.end()
		.end();

		byte[] encoded = serializer.toByteArray();
		assertCleanPrettyPrint(encoded);

		LenientTlvPullParser parser = new LenientTlvPullParser(encoded);
		LenientTlvPullParser fci = parser.parseTagLengthValuePayload(0x6F);
		assertEquals(0x84, fci.nextTag());
		assertArrayEquals(bankaxeptAid, fci.getPayload());

		LenientTlvPullParser proprietary = fci.parseTagLengthValuePayload(0xA5);
		assertEquals(0x50, proprietary.nextTag());
		assertEquals("BankAxept", new String(proprietary.getPayload(), StandardCharsets.US_ASCII));
		assertEquals(0x87, proprietary.nextTag());
		assertEquals(1, proprietary.getBuffer()[proprietary.getBufferPayloadOffset()] & 0xFF);

		assertEquals(0x9F38, proprietary.nextTag());
		TagLengthPullParser parsedPdol = proprietary.parseTagLengthPayload();
		assertEquals(
			List.of("9F59:3", "9F5A:1", "9F02:6", "9F1A:2", "5F2A:2", "9F37:4", "9F58:1"),
			readDol(parsedPdol));
		assertFalse(parsedPdol.isMalformed());

		// Verify writeTagsToStream matches all 7 PDOL tags
		TagLengthPullParser tagStreamParser = proprietary.parseTagLengthPayload();
		ByteArrayOutputStream tagsOut = new ByteArrayOutputStream();
		assertEquals(7, tagStreamParser.writeTagsToStream(tagsOut));
		assertEquals("9F599F5A9F029F1A5F2A9F379F58", HEX.formatHex(tagsOut.toByteArray()));

		assertEquals(0x5F2D, proprietary.nextTag());
		assertEquals("noen", new String(proprietary.getPayload(), StandardCharsets.US_ASCII));
		assertEquals(-1, proprietary.nextTag());
		assertFalse(proprietary.isMalformed());
	}

	@Test
	public void testSerializeAndParseGetProcessingOptionsAndReadRecordWithCertificateAndDols() {
		// 1. GET PROCESSING OPTIONS response (Format 2 template 77)
		TlvSerializer serializer = new TlvSerializer();
		serializer.begin(0x77)
			.write(0x82, HEX.parseHex("1980"))
			.write(0x94, HEX.parseHex("080101001001010120010200"))
		.end();

		byte[] gpoBytes = serializer.toByteArray();
		assertEquals("771282021980940C080101001001010120010200", HEX.formatHex(gpoBytes));
		assertCleanPrettyPrint(gpoBytes);

		LenientTlvPullParser gpoParser = new LenientTlvPullParser(gpoBytes);
		LenientTlvPullParser gpo = gpoParser.parseTagLengthValuePayload(0x77);
		assertEquals(0x82, gpo.nextTag());
		assertEquals("1980", HEX.formatHex(gpo.getPayload()));
		assertEquals(0x94, gpo.nextTag());
		assertEquals("080101001001010120010200", HEX.formatHex(gpo.getPayload()));
		assertEquals(-1, gpo.nextTag());
		assertFalse(gpo.isMalformed());

		// 2. READ RECORD response (70) containing CDOL1, CDOL2, CVM list, and a 176-byte Issuer Public Key Certificate
		//    (exercises long-form 0x81 length encoding for both primitive 90 and constructed template 70)
		TagLengthSerializer cdol1 = new TagLengthSerializer()
			.write(0x9F02, 6)
			.write(0x9F03, 6)
			.write(0x9F1A, 2)
			.write(0x95, 5)
			.write(0x5F2A, 2)
			.write(0x9A, 3)
			.write(0x9C, 1)
			.write(0x9F37, 4);

		TagLengthSerializer cdol2 = new TagLengthSerializer()
			.write(0x91, 10)
			.write(0x8A, 2)
			.write(0x95, 5)
			.write(0x9F37, 4)
			.write(0x9F4C, 8);

		byte[] issuerCert = new byte[176];
		Arrays.fill(issuerCert, (byte) 0x5A);

		serializer.reset();
		serializer.begin(0x70)
			.write(0x5A, HEX.parseHex("5413330089600011"))
			.write(0x5F24, HEX.parseHex("281231"))
			.write(0x5F28, HEX.parseHex("0578"))
			.write(0x8C, cdol1)
			.write(0x8D, cdol2)
			.write(0x8E, HEX.parseHex("000000000000000042031F03"))
			.write(0x9F07, HEX.parseHex("FFC0"))
			.write(0x9F08, HEX.parseHex("0002"))
			.write(0x90, issuerCert)
		.end();

		byte[] recordBytes = serializer.toByteArray();
		// Enclosing 70 exceeds 127 bytes so length byte is 0x81 (or 0x82 if > 255)
		assertEquals(0x70, recordBytes[0] & 0xFF);
		assertTrue((recordBytes[1] & 0x80) != 0);
		assertCleanPrettyPrint(recordBytes);

		LenientTlvPullParser recParser = new LenientTlvPullParser(recordBytes);
		LenientTlvPullParser record = recParser.parseTagLengthValuePayload(0x70);
		assertEquals(0x5A, record.nextTag());
		assertEquals("5413330089600011", HEX.formatHex(record.getPayload()));
		assertEquals(0x5F24, record.nextTag());
		assertEquals("281231", HEX.formatHex(record.getPayload()));
		assertEquals(0x5F28, record.nextTag());
		assertEquals("0578", HEX.formatHex(record.getPayload()));

		assertEquals(0x8C, record.nextTag());
		assertEquals(
			List.of("9F02:6", "9F03:6", "9F1A:2", "95:5", "5F2A:2", "9A:3", "9C:1", "9F37:4"),
			readDol(record.parseTagLengthPayload()));

		assertEquals(0x8D, record.nextTag());
		assertEquals(
			List.of("91:10", "8A:2", "95:5", "9F37:4", "9F4C:8"),
			readDol(record.parseTagLengthPayload()));

		assertEquals(0x8E, record.nextTag());
		assertEquals("000000000000000042031F03", HEX.formatHex(record.getPayload()));
		assertEquals(0x9F07, record.nextTag());
		assertEquals("FFC0", HEX.formatHex(record.getPayload()));
		assertEquals(0x9F08, record.nextTag());
		assertEquals("0002", HEX.formatHex(record.getPayload()));
		assertEquals(0x90, record.nextTag());
		assertArrayEquals(issuerCert, record.getPayload());
		assertEquals(-1, record.nextTag());
		assertFalse(record.isMalformed());
	}

	@Test
	public void testSerializeAndParseGenerateAcAndContactlessKernelFFTags() {
		// 1. GENERATE AC response (77) with 128-byte Signed Dynamic Application Data (9F4B)
		byte[] sdad = new byte[128];
		for(int i = 0; i < sdad.length; i++) {
			sdad[i] = (byte) i;
		}

		TlvSerializer serializer = new TlvSerializer();
		serializer.begin(0x77)
			.writeUnsignedByte(0x9F27, 0x40)
			.writeUnsignedInt(0x9F36, 0x0042, 2)
			.write(0x9F4B, sdad)
			.write(0x9F10, HEX.parseHex("0110A00003220000000000000000000000FF"))
		.end();

		byte[] genAcBytes = serializer.toByteArray();
		assertCleanPrettyPrint(genAcBytes);

		LenientTlvPullParser genAc = new LenientTlvPullParser(genAcBytes).parseTagLengthValuePayload(0x77);
		assertEquals(0x9F27, genAc.nextTag());
		assertEquals(0x40, genAc.getBuffer()[genAc.getBufferPayloadOffset()] & 0xFF);
		assertEquals(0x9F36, genAc.nextTag());
		assertEquals("0042", HEX.formatHex(genAc.getPayload()));
		assertEquals(0x9F4B, genAc.nextTag());
		assertArrayEquals(sdad, genAc.getPayload());
		assertEquals(0x9F10, genAc.nextTag());
		assertEquals("0110A00003220000000000000000000000FF", HEX.formatHex(genAc.getPayload()));
		assertEquals(-1, genAc.nextTag());
		assertFalse(genAc.isMalformed());

		// 2. EMV Contactless Kernel tags starting with FF (FF8105 Data Record, FF8102 Tags To Write Before Gen AC)
		//    with EMV 0x00 padding (default paddingFF = false). Note that 0xFF has bit 6 set (constructed).
		serializer.reset();
		assertFalse(serializer.isPaddingFF());
		serializer.writePadding(1)
			.begin(0xFF8105)
				.write(0x5A, HEX.parseHex("5413330089600011"))
				.write(0xDF8101, HEX.parseHex("010203"))
				.writePadding(1)
			.end()
			.begin(0xFF8102)
				.write(0xDF8117, HEX.parseHex("E0"))
			.end()
			.writePadding(1);

		byte[] kernelBytes = serializer.toByteArray();
		assertCleanPrettyPrint(kernelBytes);

		LenientTlvPullParser kernelParser = new LenientTlvPullParser(kernelBytes);
		assertFalse(kernelParser.isPaddingFF());

		assertEquals(0xFF8105, kernelParser.nextTag());
		LenientTlvPullParser dataRecord = kernelParser.parseTagLengthValuePayload();
		assertEquals(0x5A, dataRecord.nextTag());
		assertEquals("5413330089600011", HEX.formatHex(dataRecord.getPayload()));
		assertEquals(0xDF8101, dataRecord.nextTag());
		assertEquals("010203", HEX.formatHex(dataRecord.getPayload()));
		assertEquals(-1, dataRecord.nextTag());
		assertFalse(dataRecord.isMalformed());

		assertEquals(0xFF8102, kernelParser.nextTag());
		LenientTlvPullParser tagsBeforeGenAc = kernelParser.parseTagLengthValuePayload();
		assertEquals(0xDF8117, tagsBeforeGenAc.nextTag());
		assertEquals("E0", HEX.formatHex(tagsBeforeGenAc.getPayload()));
		assertEquals(-1, tagsBeforeGenAc.nextTag());
		assertFalse(tagsBeforeGenAc.isMalformed());

		assertEquals(-1, kernelParser.nextTag());
		assertFalse(kernelParser.isMalformed());
	}

	private static List<String> readDol(TagLengthPullParser parser) {
		List<String> entries = new ArrayList<>();
		int tag;
		while((tag = parser.nextTag()) != -1) {
			entries.add(Integer.toHexString(tag).toUpperCase() + ":" + parser.getLength());
		}
		return entries;
	}

	private static void assertCleanPrettyPrint(byte[] encoded) {
		String printed = PRETTY_PRINTER.tlv(encoded).toString();
		assertFalse(printed.contains(TlvPrettyPrinter.MALFORMED_TAG), printed);
		assertFalse(printed.contains(TlvPrettyPrinter.MALFORMED_LENGTH), printed);
	}

}
