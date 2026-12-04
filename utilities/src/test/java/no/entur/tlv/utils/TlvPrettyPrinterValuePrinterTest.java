package no.entur.tlv.utils;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * A value printer is given the content of a data object only if its length is well-formed: content which is cut off, or
 * which is the rest of the data, is not what a value printer expects.
 */

public class TlvPrettyPrinterValuePrinterTest {

	// reads the first byte of the value
	private static final TlvPrettyPrinter PRETTY_PRINTER = TlvPrettyPrinter.newBuilder()
			.withPrettyPrinter(0x5A, (payload, offset, length, output, indent) -> output.append("first byte ").append(String.format("%02X", payload[offset])))
			.build();

	@Test
	public void testWellFormed() {
		String expected = "5A 02 \n"
				+ "      01 AB \n"
				+ "first byte 01\n";

		assertEquals(expected, PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A02" + "01AB")).toString());
	}

	@Test
	public void testLengthPastTheEndWithoutContent() {
		// the value printer would read past the data
		assertEquals("5A 01 [malformed length]\n      \n", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A01")).toString());
	}

	@Test
	public void testLengthPastTheEnd() {
		assertEquals("5A 05 [malformed length]\n      01 02 \n", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A05" + "0102")).toString());
	}

	@Test
	public void testIndefiniteLength() {
		assertEquals("5A 80 [malformed length]\n      01 02 \n", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A80" + "0102")).toString());
	}

	@Test
	public void testLengthOfMoreThanFourBytes() {
		assertEquals("5A 85 [malformed length]\n      01 AB \n", PRETTY_PRINTER.tlv(HexFormat.of().parseHex("5A850000000002" + "01AB")).toString());
	}

}
