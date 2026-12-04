package no.entur.tlv.utils;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * Data which the parsers do not return, as it is malformed, is printed as far as it can be read, and marked where the
 * parsers stop.
 */

public class TlvPrettyPrinterLenientTest {

	private static final TlvPrettyPrinter PRETTY_PRINTER = TlvPrettyPrinter.newBuilder().build();

	// a length past the end of its level: the content up to that end

	@Test
	public void testTlvLengthPastTheEndOfPrimitive() {
		assertEquals("5A 05 [malformed length]\n      01 02 \n", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A05" + "0102")).toString());
	}

	@Test
	public void testTlvLengthPastTheEndOfConstructed() {
		String expected = "70 10 [malformed length]\n"
				+ "      5A 01 \n"
				+ "            01 \n"
				+ "      5A 01 \n"
				+ "            02 \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("7010" + "5A0101" + "5A0102")).toString());
	}

	// indefinite length: the content up to its end-of-contents (00 00)

	@Test
	public void testTlvIndefiniteLengthUpToEndOfContents() {
		// the parent goes on after the end-of-contents
		String expected = "70 80 [malformed length]\n"
				+ "      5A 01 \n"
				+ "            01 \n"
				+ "5A 01 \n"
				+ "      02 \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("7080" + "5A0101" + "0000" + "5A0102")).toString());
	}

	@Test
	public void testTlvIndefiniteLengthInIndefiniteLength() {
		String expected = "70 80 [malformed length]\n"
				+ "      71 80 [malformed length]\n"
				+ "            5A 01 \n"
				+ "                  01 \n"
				+ "5A 01 \n"
				+ "      02 \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("7080" + "7180" + "5A0101" + "0000" + "0000" + "5A0102")).toString());
	}

	@Test
	public void testTlvIndefiniteLengthWithoutEndOfContents() {
		String expected = "70 80 [malformed length]\n"
				+ "      5A 01 \n"
				+ "            01 \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("7080" + "5A0101")).toString());
	}

	@Test
	public void testTlvIndefiniteLengthOfPrimitive() {
		// not even BER has this, so the content is the rest of the level
		assertEquals("5A 80 [malformed length]\n      01 02 \n", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A80" + "0102")).toString());
	}

	// every place where the parsers would stop is marked

	@Test
	public void testTlvTwoFiveByteTags() {
		String expected = "1F DF 82 83 04 01 [malformed tag]\n"
				+ "                  AA \n"
				+ "1F DF 82 83 05 01 [malformed tag]\n"
				+ "                  BB \n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("1FDF82830401AA" + "1FDF82830501BB")).toString());
	}

	// tag-length

	@Test
	public void testTagLengthAfterFiveByteTag() {
		byte[] tagLengths = HexFormat.of().parseHex("1FDF82830406" + "9F0206");
		StringBuilder output = new StringBuilder();

		PRETTY_PRINTER.tl(tagLengths, 0, tagLengths.length, output, 0, 0);

		assertEquals("1F DF 82 83 04 06 [malformed tag]\n9F 02 06 \n", output.toString());
	}

}
