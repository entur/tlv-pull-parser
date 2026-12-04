package no.entur.tlv.utils;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * A tag of more than 4 bytes is marked as malformed, as the parsers stop there (it does not fit in an int), but it is
 * printed in full, and so is what follows it, except in tag-length lists with the values elsewhere.
 */

public class TlvPrettyPrinterLongTagTest {

	private static final TlvPrettyPrinter PRETTY_PRINTER = TlvPrettyPrinter.newBuilder().build();

	// tag-length-value

	@Test
	public void testTlvFourByteTag() {
		String expected = "DF 81 82 03 01 \n"
				+ "               AA \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("DF818203" + "01" + "AA")).toString());
	}

	@Test
	public void testTlvFiveByteTagIsMalformed() {
		assertEquals("1F DF 82 83 04 01 [malformed tag]\n                  AA \n", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("1FDF828304" + "01" + "AA")).toString());
	}

	@Test
	public void testTlvAfterFiveByteTag() {
		// the parsers stop at the 5 byte tag, and do not return the second 5A
		String expected = "5A 01 \n"
				+ "      01 \n"
				+ "1F DF 82 83 04 01 [malformed tag]\n"
				+ "                  AA \n"
				+ "5A 01 \n"
				+ "      02 \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A0101" + "1FDF828304" + "01AA" + "5A0102")).toString());
	}

	@Test
	public void testTlvFiveByteTagInPayloadDoesNotEndTheParent() {
		String expected = "70 07 \n"
				+ "      1F DF 82 83 04 01 [malformed tag]\n"
				+ "                        AA \n"
				+ "5A 01 \n"
				+ "      01 \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("7007" + "1FDF828304" + "01AA" + "5A0101")).toString());
	}

	// tag-length

	@Test
	public void testTagLengthFiveByteTagIsMalformed() {
		byte[] tagLengths = HexFormat.of().parseHex("9F0206" + "1FDF82830406");
		StringBuilder output = new StringBuilder();

		PRETTY_PRINTER.tl(tagLengths, 0, tagLengths.length, output, 0, 0);

		assertEquals("9F 02 06 \n1F DF 82 83 04 06 [malformed tag]\n", output.toString());
	}

	// tag-length with the values elsewhere

	@Test
	public void testTagLengthWithExternalValueFiveByteTagIsMalformed() {
		byte[] tagLengths = HexFormat.of().parseHex("9F0201" + "1FDF82830401");
		StringBuilder output = new StringBuilder();

		PRETTY_PRINTER.tagLengthWithExternalValue(tagLengths, 0, tagLengths.length, output, 0, 0, HexFormat.of().parseHex("42AA"), 0);

		String expected = "9F 02 01 :\n"
				+ "         42\n"
				+ "1F DF 82 83 [malformed tag]\n";
		assertEquals(expected, output.toString());
	}

}
