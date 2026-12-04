package no.entur.tlv.utils;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * A tag of more than 4 bytes is printed as malformed, as the parsers do not return it (it does not fit in an int): the
 * level ends there, as in the parsers, and its bytes up to the end of the level are printed.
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
		assertEquals("1F DF 82 83 04 01 AA [malformed]\n", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("1FDF828304" + "01" + "AA")).toString());
	}

	@Test
	public void testTlvFiveByteTagEndsTheLevel() {
		// the second 5A is printed as bytes only, as the parsers do not return it
		String expected = "5A 01 \n"
				+ "      01 \n"
				+ "1F DF 82 83 04 01 AA 5A 01 02 [malformed]\n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A0101" + "1FDF828304" + "01AA" + "5A0102")).toString());
	}

	@Test
	public void testTlvFiveByteTagInPayloadDoesNotEndTheParent() {
		String expected = "70 07 \n"
				+ "      1F DF 82 83 04 01 AA [malformed]\n"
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

		assertEquals("9F 02 06 \n1F DF 82 83 04 06 [malformed]\n", output.toString());
	}

	// tag-length with the values elsewhere

	@Test
	public void testTagLengthWithExternalValueFiveByteTagIsMalformed() {
		byte[] tagLengths = HexFormat.of().parseHex("9F0201" + "1FDF82830401");
		StringBuilder output = new StringBuilder();

		PRETTY_PRINTER.tagLengthWithExternalValue(tagLengths, 0, tagLengths.length, output, 0, 0, HexFormat.of().parseHex("42AA"), 0);

		String expected = "9F 02 01 :\n"
				+ "         42\n"
				+ "1F DF 82 83 04 01 [malformed]\n";
		assertEquals(expected, output.toString());
	}

}
