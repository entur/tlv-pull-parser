package no.entur.tlv.utils;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * 'FF' bytes before, between and after data objects are padding if so set, as in ISO/IEC 7816-4 (section 5.2.2). By
 * default 'FF' is the first byte of a tag, as in EMV, see {@linkplain TlvPrettyPrinterPaddingTest}.
 */

public class TlvPrettyPrinterPaddingFFTest {

	private static final TlvPrettyPrinter PRETTY_PRINTER = TlvPrettyPrinter.newBuilder()
			.withTag(ByteArrayKey.create("5A"), "Application PAN")
			.withTag(ByteArrayKey.create("9F02"), "Amount")
			.withPaddingFF(true)
			.build();

	private static final TlvPrettyPrinter EMV_PRETTY_PRINTER = TlvPrettyPrinter.newBuilder()
			.withTag(ByteArrayKey.create("5A"), "Application PAN")
			.withTag(ByteArrayKey.create("9F02"), "Amount")
			.build();

	// tag-length-value

	@Test
	public void testTlvPaddingFF() {
		String expected = "5A 01 -- Application PAN \n"
				+ "      01 \n"
				+ "5A 01 -- Application PAN \n"
				+ "      02 \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("FF" + "5A0101" + "FFFF" + "5A0102" + "FF")).toString());
	}

	@Test
	public void testTlvPadding00AndFF() {
		String expected = "5A 01 -- Application PAN \n"
				+ "      01 \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("00FF" + "5A0101" + "FF00")).toString());
	}

	@Test
	public void testTlvPaddingFFOnly() {
		assertEquals("", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("FFFF")).toString());
	}

	@Test
	public void testTlvPaddingFFInPayload() {
		String expected = "70 05 \n"
				+ "      5A 01 -- Application PAN \n"
				+ "            01 \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("7005" + "FF" + "5A0101" + "FF")).toString());
	}

	@Test
	public void testTlvPaddingFFInTagLengthPayload() {
		String expected = "8C 05 \n"
				+ "      9F 02 06 -- Amount\n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("8C05" + "FF" + "9F0206" + "FF")).toString());
	}

	@Test
	public void testTlvPaddingFFBeforeWhatWouldBeATwoByteTag() {
		// 5F01 with 6E 00 as its payload
		String expected = "5F 01 02 \n"
				+ "         6E 00 \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("FF" + "5F0102" + "6E00")).toString());
	}

	@Test
	public void testTlvWithoutPaddingFFTheSameBytesAreAnotherTag() {
		// FF5F with 02 as its payload, which is cut off, and then 6E
		String expected = "FF 5F 01 \n"
				+ "         02 [malformed length]\n"
				+ "6E 00 \n";

		assertEquals(expected, EMV_PRETTY_PRINTER.tlv(HexFormat.of().parseHex("FF" + "5F0102" + "6E00")).toString());
	}

	@Test
	public void testTlvFFInPayloadIsNotPadding() {
		String expected = "5A 02 -- Application PAN \n"
				+ "      FF FF \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A02FFFF")).toString());
	}

	@Test
	public void testTlvTagWithoutLengthAfterPaddingFF() {
		assertEquals("5A -- Application PAN [malformed length]\n", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("FF" + "5A")).toString());
	}

	// tag-length

	@Test
	public void testTagLengthPaddingFF() {
		byte[] tagLengths = HexFormat.of().parseHex("FF" + "9F0206" + "FFFF" + "5A08" + "FF");
		StringBuilder output = new StringBuilder();

		PRETTY_PRINTER.tl(tagLengths, 0, tagLengths.length, output, 0, 0);

		assertEquals("9F 02 06 -- Amount\n5A 08 -- Application PAN\n", output.toString());
	}

	// tag-length with the values elsewhere

	@Test
	public void testTagLengthWithExternalValuePaddingFF() {
		byte[] tagLengths = HexFormat.of().parseHex("FF" + "9F0201" + "FF" + "5A01" + "FF");
		StringBuilder output = new StringBuilder();

		PRETTY_PRINTER.tagLengthWithExternalValue(tagLengths, 0, tagLengths.length, output, 0, 0, HexFormat.of().parseHex("4243"), 0);

		String expected = "9F 02 01 -- Amount:\n"
				+ "         42\n"
				+ "5A 01 -- Application PAN:\n"
				+ "      43\n";
		assertEquals(expected, output.toString());
	}

}
