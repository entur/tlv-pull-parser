package no.entur.tlv.utils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/**
 * Data objects are printed in at most {@value TlvPrettyPrinter#MAXIMUM_DEPTH} constructed data objects; the content of one
 * nested deeper is printed as bytes, so that data, also malformed data, cannot nest the printer until it runs out of stack.
 */

public class TlvPrettyPrinterDepthTest {

	private static final TlvPrettyPrinter PRETTY_PRINTER = TlvPrettyPrinter.newBuilder().build();

	@Test
	public void testNestedUpToTheMaximumDepth() {
		// 5A 01 01 in 32 data objects 70
		String hex = "5A0101";
		for (int i = 0; i < TlvPrettyPrinter.MAXIMUM_DEPTH; i++) {
			hex = "70" + String.format("%02X", hex.length() / 2) + hex;
		}

		String printed = PRETTY_PRINTER.tlv(HexFormat.of().parseHex(hex)).toString();

		assertFalse(printed.contains(TlvPrettyPrinter.NESTED_TOO_DEEP));
		assertTrue(printed.endsWith(" ".repeat(192) + "5A 01 \n" + " ".repeat(198) + "01 \n"));
	}

	@Test
	public void testNestedDeeperThanTheMaximumDepth() {
		// 5A 01 01 in 33 data objects 70: the content of the innermost is printed as bytes
		String hex = "5A0101";
		for (int i = 0; i < TlvPrettyPrinter.MAXIMUM_DEPTH + 1; i++) {
			hex = "70" + String.format("%02X", hex.length() / 2) + hex;
		}

		String printed = PRETTY_PRINTER.tlv(HexFormat.of().parseHex(hex)).toString();

		assertTrue(printed.endsWith(" ".repeat(192) + "70 03 " + TlvPrettyPrinter.NESTED_TOO_DEEP + "\n" + " ".repeat(198) + "5A 01 01 \n"));
	}

	@Test
	public void testIndefiniteLengthNestedDeeply() {
		// 100000 data objects 70 of indefinite length, each in the one before
		byte[] data = HexFormat.of().parseHex("7080".repeat(100_000));

		String printed = PRETTY_PRINTER.tlv(data).toString();

		assertTrue(printed.contains(TlvPrettyPrinter.NESTED_TOO_DEEP));
		assertEquals(printed.indexOf(TlvPrettyPrinter.NESTED_TOO_DEEP), printed.lastIndexOf(TlvPrettyPrinter.NESTED_TOO_DEEP));
	}

	@Test
	public void testLengthPastTheEndNestedDeeply() {
		// 20000 data objects 70 whose length is past the end, so that the content of each is the rest of the data
		byte[] data = HexFormat.of().parseHex("7083FFFFFF".repeat(20_000));

		String printed = PRETTY_PRINTER.tlv(data).toString();

		assertTrue(printed.contains(TlvPrettyPrinter.NESTED_TOO_DEEP));
		assertEquals(printed.indexOf(TlvPrettyPrinter.NESTED_TOO_DEEP), printed.lastIndexOf(TlvPrettyPrinter.NESTED_TOO_DEEP));
	}

}
