package no.entur.tlv.utils;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

import no.entur.tlv.parser.LenientTlvPullParser;

/**
 * The tag which the parser returns is the tag as the pretty printer prints it, so that it can be copied into the code.
 */

public class TagAsPrintedTest {

	@Test
	public void testThreeByteTagIsAsPrinted() {
		// Balance Read Before Gen AC
		byte[] data = HexFormat.of().parseHex("DF8104" + "01" + "AA");

		String printed = TlvPrettyPrinter.newBuilder().build().tlv(data).toString();
		LenientTlvPullParser parser = new LenientTlvPullParser(data);

		assertEquals("DF 81 04 01 \n            AA \n", printed);
		assertEquals(0xDF8104, parser.nextTag());
	}

}
