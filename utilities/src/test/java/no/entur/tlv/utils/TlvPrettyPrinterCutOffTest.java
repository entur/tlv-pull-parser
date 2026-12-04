package no.entur.tlv.utils;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * Data which is cut off in a tag, or before the length of a tag, is printed as malformed, rather than left out, so that a
 * printout of data which is cut off does not look complete.
 */

public class TlvPrettyPrinterCutOffTest {

	private static final TlvPrettyPrinter PRETTY_PRINTER = TlvPrettyPrinter.newBuilder()
			.withTag(ByteArrayKey.create("5A"), "Application PAN")
			.withTag(ByteArrayKey.create("9F02"), "Amount")
			.build();

	// tag-length-value

	@Test
	public void testTlvCutOffTag() {
		String expected = "5A 01 -- Application PAN \n"
				+ "      01 \n"
				+ "9F [malformed tag]\n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A0101" + "9F")).toString());
	}

	@Test
	public void testTlvCutOffThreeByteTag() {
		assertEquals("9F 81 [malformed tag]\n", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("9F81")).toString());
	}

	@Test
	public void testTlvTagWithoutLength() {
		String expected = "5A 01 -- Application PAN \n"
				+ "      01 \n"
				+ "5A -- Application PAN [malformed length]\n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A0101" + "5A")).toString());
	}

	@Test
	public void testTlvMultiByteTagWithoutLength() {
		assertEquals("9F 02 -- Amount [malformed length]\n", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("9F02")).toString());
	}

	@Test
	public void testTlvCutOffTagInPayload() {
		String expected = "70 04 \n"
				+ "      5A 01 -- Application PAN \n"
				+ "            01 \n"
				+ "      9F [malformed tag]\n"
				+ "5A 01 -- Application PAN \n"
				+ "      02 \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("7004" + "5A0101" + "9F" + "5A0102")).toString());
	}

	// tag-length

	@Test
	public void testTagLengthCutOffTag() {
		byte[] tagLengths = HexFormat.of().parseHex("9F0206" + "9F");
		StringBuilder output = new StringBuilder();

		PRETTY_PRINTER.tl(tagLengths, 0, tagLengths.length, output, 0, 0);

		assertEquals("9F 02 06 -- Amount\n9F [malformed tag]\n", output.toString());
	}

	@Test
	public void testTagLengthTagWithoutLength() {
		byte[] tagLengths = HexFormat.of().parseHex("9F0206" + "5A");
		StringBuilder output = new StringBuilder();

		PRETTY_PRINTER.tl(tagLengths, 0, tagLengths.length, output, 0, 0);

		assertEquals("9F 02 06 -- Amount\n5A -- Application PAN [malformed length]\n", output.toString());
	}

	// tag-length with the values elsewhere

	@Test
	public void testTagLengthWithExternalValueCutOffTag() {
		byte[] tagLengths = HexFormat.of().parseHex("9F0201" + "9F");
		StringBuilder output = new StringBuilder();

		PRETTY_PRINTER.tagLengthWithExternalValue(tagLengths, 0, tagLengths.length, output, 0, 0, HexFormat.of().parseHex("42"), 0);

		String expected = "9F 02 01 -- Amount:\n"
				+ "         42\n"
				+ "9F [malformed tag]\n";
		assertEquals(expected, output.toString());
	}

	@Test
	public void testTagLengthWithExternalValueTagWithoutLength() {
		byte[] tagLengths = HexFormat.of().parseHex("9F0201" + "5A");
		StringBuilder output = new StringBuilder();

		PRETTY_PRINTER.tagLengthWithExternalValue(tagLengths, 0, tagLengths.length, output, 0, 0, HexFormat.of().parseHex("42"), 0);

		String expected = "9F 02 01 -- Amount:\n"
				+ "         42\n"
				+ "5A -- Application PAN [malformed length]\n";
		assertEquals(expected, output.toString());
	}

}
