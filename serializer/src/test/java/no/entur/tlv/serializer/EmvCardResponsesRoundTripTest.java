package no.entur.tlv.serializer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import no.entur.tlv.parser.LenientTlvPullParser;
import no.entur.tlv.parser.TagLengthPullParser;
import no.entur.tlv.utils.TlvPrettyPrinter;

/**
 * Parse every response from the recorded real EMV cards (shared with the {@code parser} module), re-serialize every TLV
 * tree and DOL using {@link TlvSerializer} and {@link TagLengthSerializer}, and verify exact byte-for-byte round-trip
 * equality.
 */

public class EmvCardResponsesRoundTripTest {

	private static final Path DIRECTORY = Paths.get("..", "parser", "src", "test", "resources", "emv");
	private static final TlvPrettyPrinter PRETTY_PRINTER = TlvPrettyPrinter.newBuilder().build();

	static Stream<Path> files() throws IOException {
		try(Stream<Path> files = Files.list(DIRECTORY)) {
			return files.filter(f -> f.toString().endsWith(".txt")).sorted().toList().stream();
		}
	}

	@ParameterizedTest
	@MethodSource("files")
	public void testRoundTripRealEmvCardResponses(Path file) throws IOException {
		TlvSerializer tlvSerializer = new TlvSerializer();
		TagLengthSerializer dolSerializer = new TagLengthSerializer();

		int responseIndex = 0;
		for(String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
			if(line.startsWith("#") || line.isBlank()) {
				continue;
			}
			byte[] apdu = HexFormat.of().parseHex(line.split(" ")[1]);
			byte[] expectedPayload = Arrays.copyOf(apdu, apdu.length - 2);
			String message = file.getFileName() + " response " + responseIndex++;

			LenientTlvPullParser parser = new LenientTlvPullParser();
			parser.setResponseApduPayload(apdu);

			tlvSerializer.reset();
			reencodeTlv(parser, 0, expectedPayload.length, tlvSerializer, dolSerializer);
			assertFalse(parser.isMalformed(), message);

			byte[] encoded = tlvSerializer.toByteArray();
			assertArrayEquals(expectedPayload, encoded, message);

			// Pretty printer also accepts the re-serialized output cleanly
			String printed = PRETTY_PRINTER.tlv(encoded).toString();
			assertFalse(printed.contains(TlvPrettyPrinter.MALFORMED_TAG), message);
			assertFalse(printed.contains(TlvPrettyPrinter.MALFORMED_LENGTH), message);
		}
	}

	private static void reencodeTlv(LenientTlvPullParser parser, int start, int limit, TlvSerializer out, TagLengthSerializer dolSerializer) {
		int cursor = start;
		byte[] buffer = parser.getBuffer();

		int tag;
		while((tag = parser.nextTag()) != -1) {
			// Preserve any leading/inter-element 0x00 padding bytes present on the card
			int padding = countLeadingZeroPadding(buffer, cursor, parser.getBufferPayloadOffset());
			if(padding > 0) {
				out.writePadding(padding);
			}

			int payloadOffset = parser.getBufferPayloadOffset();
			int payloadLength = parser.getBufferPayloadLength();
			cursor = payloadOffset + payloadLength;

			if(isTagLengthList(tag)) {
				dolSerializer.reset();
				TagLengthPullParser tlParser = parser.parseTagLengthPayload();
				reencodeTagLengths(tlParser, payloadOffset, cursor, dolSerializer);
				assertFalse(tlParser.isMalformed());
				out.write(tag, dolSerializer);
			} else if(isConstructed(tag)) {
				out.begin(tag);
				LenientTlvPullParser child = parser.parseTagLengthValuePayload();
				reencodeTlv(child, payloadOffset, cursor, out, dolSerializer);
				assertFalse(child.isMalformed());
				out.end();
			} else {
				out.write(tag, buffer, payloadOffset, payloadLength);
			}
		}

		// Preserve any trailing 0x00 padding bytes
		int trailingPadding = limit - cursor;
		if(trailingPadding > 0) {
			for(int i = cursor; i < limit; i++) {
				assertEquals(0, buffer[i]);
			}
			out.writePadding(trailingPadding);
		}
	}

	private static void reencodeTagLengths(TagLengthPullParser parser, int start, int limit, TagLengthSerializer out) {
		int tag;
		while((tag = parser.nextTag()) != -1) {
			out.write(tag, parser.getLength());
		}
	}

	private static int countLeadingZeroPadding(byte[] buffer, int from, int limit) {
		int count = 0;
		while(from + count < limit && buffer[from + count] == 0x00) {
			count++;
		}
		return count;
	}

	private static boolean isTagLengthList(int tag) {
		return tag == 0x8C || tag == 0x8D || tag == 0x9F38;
	}

	private static boolean isConstructed(int tag) {
		int first = tag;
		while((first >>> 8) != 0) {
			first >>>= 8;
		}
		return (first & 0x20) != 0;
	}

}
