package no.entur.tlv.utils;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import no.entur.tlv.parser.LenientTlvPullParser;
import no.entur.tlv.parser.TagLengthPullParser;

// https://stackoverflow.com/questions/58299515/read-emv-data-from-mastercard-visa-debit-credit-card

public class TlvPrettyPrinter {

	/** Printed after data which the parsers do not return, as it is malformed. */
	public static final String MALFORMED = "[malformed]";

	public static Builder newBuilder() {
		return new Builder();
	}
	
	public static class Builder {

		public static Builder newBuilder() {
			return new Builder();
		}

		private Map<ByteArrayKey, TagValuePrettyPrinter> prettyPrinters = new HashMap<>();

		private Map<ByteArrayKey, String> tags = new HashMap<>();
		private Set<ByteArrayKey> strings = new HashSet<>();

		private boolean paddingFF;

		/**
		 * Set whether 'FF' bytes before, between and after data objects are padding, like '00' bytes. ISO/IEC 7816-4
		 * (section 5.2.2) allows both as padding, and 'FF' is not a valid first byte of a tag there. EMV allows only '00'
		 * (Book 3, Annex B), and has tags which start with 'FF' (like FF60 and FF8105), so by default 'FF' is the first
		 * byte of a tag.
		 *
		 * @param paddingFF true if 'FF' is padding (ISO/IEC 7816-4), false if it is the first byte of a tag (EMV)
		 * @return this builder
		 */

		public Builder withPaddingFF(boolean paddingFF) {
			this.paddingFF = paddingFF;
			return this;
		}

		public Builder withTags(Map<ByteArrayKey, String> tags) {
			this.tags.putAll(tags);
			return this;
		}

		public Builder withTag(ByteArrayKey key, String string) {
			this.tags.put(key, string);
			return this;
		}

		public Builder withStrings(Set<ByteArrayKey> strings) {
			this.strings.addAll(strings);
			return this;
		}

		public Builder withString(ByteArrayKey key) {
			this.strings.add(key);
			return this;
		}

		public Builder withPrettyPrinter(int tagAsBytes, ValueParser<?> parser) {
			return withPrettyPrinter(tagAsBytes, new ToStringTagValuePrettyPrinter(parser));
		}

		public Builder withPrettyPrinter(int tagAsBytes, TagValuePrettyPrinter prettyPrinter) {

			if(tagAsBytes >= 0x10000) {
				throw new IllegalArgumentException();
			}

			byte[] key;
			if(tagAsBytes >= 0x100) {
				key = new byte[] {(byte) ((tagAsBytes >>> 8) & 0xFF), (byte) ((tagAsBytes >>> 0) & 0xFF)};
			} else {
				key = new byte[] {(byte) ((tagAsBytes >>> 0) & 0xFF)};
			}

			prettyPrinters.put(new ByteArrayKey(key), prettyPrinter);

			return this;
		}

		public TlvPrettyPrinter build() {
			return new TlvPrettyPrinter(strings, tags, prettyPrinters, paddingFF);
		}

	}


	private final Map<ByteArrayKey, String> tags;
	private final Set<ByteArrayKey> strings;
	private final Map<ByteArrayKey, TagValuePrettyPrinter> values;

	// whether FF is padding (ISO/IEC 7816-4), rather than the first byte of a tag (EMV)
	private final boolean paddingFF;

	public TlvPrettyPrinter(Set<ByteArrayKey> strings, Map<ByteArrayKey, String> tags, Map<ByteArrayKey, TagValuePrettyPrinter> values) {
		this(strings, tags, values, false);
	}

	/**
	 * Create a pretty printer, see also {@link #newBuilder()}.
	 *
	 * @param strings   the tags whose values are printed as UTF-8 strings
	 * @param tags      the descriptions of the tags
	 * @param values    the pretty printers of the values of tags
	 * @param paddingFF true if 'FF' is padding (ISO/IEC 7816-4), false if it is the first byte of a tag (EMV), see
	 *                  {@link Builder#withPaddingFF(boolean)}
	 */

	public TlvPrettyPrinter(Set<ByteArrayKey> strings, Map<ByteArrayKey, String> tags, Map<ByteArrayKey, TagValuePrettyPrinter> values, boolean paddingFF) {
		this.tags = tags;
		this.strings = strings;
		this.values = values;
		this.paddingFF = paddingFF;
	}

	public String responseAPDU(byte[] buffer) {
		return tlv(buffer, 0, buffer.length - 2).toString();
	}

	public String responseAPDU(byte[] buffer, int indent) {
		return tlv(buffer, 0, buffer.length - 2, indent).toString();
	}

	public StringBuilder tlv(byte[] buffer) {
		return tlv(buffer, 0, buffer.length);
	}

	public StringBuilder tlv(byte[] buffer, int indent) {
		return tlv(buffer, 0, buffer.length, indent);
	}

	public StringBuilder tlv(byte[] buffer, int offset, int length) {
		return tlv(buffer, offset, length, 0);
	}
	
	public StringBuilder tlv(byte[] buffer, int offset, int length, int indent) {
		StringBuilder stringBuilder = new StringBuilder();

		tlv(buffer, offset, offset + length, stringBuilder, 0, indent);

		return stringBuilder;
	}

	/**
	 * Print TLV data: each data object which {@linkplain LenientTlvPullParser} returns, and the data objects in it, if it is
	 * constructed or a tag-length list. Data which the parser does not return, as it is malformed (see
	 * {@linkplain LenientTlvPullParser#isMalformed()}), is printed as its bytes up to the end of its level, followed by
	 * {@value #MALFORMED}.
	 *
	 * @param buffer        the data
	 * @param offset        the start of the data in the buffer
	 * @param limit         the end of the data in the buffer
	 * @param stringBuilder to print to
	 * @param level         the level of the data
	 * @param indent        the number of spaces before each line
	 */

	public void tlv(byte[] buffer, int offset, int limit, StringBuilder stringBuilder, int level, int indent) {
		LenientTlvPullParser parser = new LenientTlvPullParser(buffer, offset, limit - offset);
		parser.setPaddingFF(paddingFF);

		tlv(parser, limit, stringBuilder, level, indent);
	}

	private void tlv(LenientTlvPullParser parser, int limit, StringBuilder stringBuilder, int level, int indent) {
		byte[] buffer = parser.getBuffer();

		int tag;
		while((tag = parser.nextTag()) != -1) {
			int tagOffset = parser.getTagOffset();
			int tagLength = getTagLength(tag);

			printTagAndLength(buffer, tagOffset, tagLength, stringBuilder, level, indent);

			ByteArrayKey key = new ByteArrayKey(buffer, tagOffset, tagLength);
			String description = tags.get(key);
			if(description != null)  {
				stringBuilder.append("-- ");
				stringBuilder.append(description);
				stringBuilder.append(' ');
			}

			int payloadOffset = parser.getBufferPayloadOffset();
			int payloadLength = parser.getBufferPayloadLength();

			if(isTagLength(tag)) {
				stringBuilder.append('\n');
				tl(parser.parseTagLengthPayload(), payloadOffset + payloadLength, stringBuilder, level + tagLength + 1, indent);
			} else if((buffer[tagOffset] & 0x20) != 0) {
				// constructed
				stringBuilder.append('\n');
				tlv(parser.parseTagLengthValuePayload(), payloadOffset + payloadLength, stringBuilder, level + tagLength + 1, indent);
			} else {
				boolean certificate = isCertificateData(tag);

				int insets = level + tagLength + 1;
				stringBuilder.append('\n');
				for(int i = 0; i < indent; i++) {
					stringBuilder.append(' ');
				}
				for(int i = 0; i < insets * 3; i++) {
					stringBuilder.append(' ');
				}

				if(strings.contains(key)) {
					stringBuilder.append(new String(buffer, payloadOffset, payloadLength, StandardCharsets.UTF_8));
					stringBuilder.append(' ');
				} else {
					for(int i = payloadOffset; i < payloadOffset + payloadLength; i++) {
						stringBuilder.append(String.format("%02X", buffer[i]));
						if(!certificate) {
							stringBuilder.append(' ');
						}
					}
				}

				stringBuilder.append('\n');

				TagValuePrettyPrinter tagValuePrettyPrinter = values.get(key);
				if(tagValuePrettyPrinter != null) {
					tagValuePrettyPrinter.append(buffer, payloadOffset, payloadLength, stringBuilder, indent + insets * 3);
					stringBuilder.append('\n');
				}
			}
		}

		if(parser.isMalformed()) {
			malformed(buffer, parser.getTagOffset(), limit, stringBuilder, level, indent);
		}
	}

	private boolean isTagLength(int tag) {
		return tag == 0x8C || tag == 0x8D || tag == 0x9F38;
	}

	private boolean isCertificateData(int tag) {
		
		// issuer
		switch(tag) {
		case 0x92: 
		case 0x9F32:
		case 0x90:
			return true;
		default :
		}
		
		// icc
		switch(tag) {
		case 0x9F48: 
		case 0x9F47:
		case 0x9F46:
			return true;
		default :
		}
		
		return false;
	}

	/**
	 * Print a tag-length list: each tag-length pair which {@linkplain TagLengthPullParser} returns. Data which the parser
	 * does not return, as it is malformed (see {@linkplain TagLengthPullParser#isMalformed()}), is printed as its bytes up
	 * to the end, followed by {@value #MALFORMED}.
	 *
	 * @param buffer        the data
	 * @param offset        the start of the data in the buffer
	 * @param limit         the end of the data in the buffer
	 * @param stringBuilder to print to
	 * @param level         the level of the data
	 * @param indent        the number of spaces before each line
	 */

	public void tl(byte[] buffer, int offset, int limit, StringBuilder stringBuilder, int level, int indent) {
		TagLengthPullParser parser = new TagLengthPullParser(buffer, offset, limit - offset);
		parser.setPaddingFF(paddingFF);

		tl(parser, limit, stringBuilder, level, indent);
	}

	private void tl(TagLengthPullParser parser, int limit, StringBuilder stringBuilder, int level, int indent) {
		byte[] buffer = parser.getBuffer();

		int tag;
		while((tag = parser.nextTag()) != -1) {
			int tagOffset = parser.getTagOffset();
			int tagLength = getTagLength(tag);

			printTagAndLength(buffer, tagOffset, tagLength, stringBuilder, level, indent);

			String description = tags.get(new ByteArrayKey(buffer, tagOffset, tagLength));
			if(description != null)  {
				stringBuilder.append("-- ");
				stringBuilder.append(description);
			}

			stringBuilder.append('\n');
		}

		if(parser.isMalformed()) {
			malformed(buffer, parser.getTagOffset(), limit, stringBuilder, level, indent);
		}
	}

	/**
	 * Print a tag-length list with the values, which are elsewhere: each tag-length pair which
	 * {@linkplain TagLengthPullParser} returns, with its value. Data which the parser does not return, as it is malformed
	 * (see {@linkplain TagLengthPullParser#isMalformed()}), is printed as its bytes up to the end, followed by
	 * {@value #MALFORMED}, and so is a pair for which there are not enough values.
	 *
	 * @param buffer        the tag-length list
	 * @param offset        the start of the list in the buffer
	 * @param limit         the end of the list in the buffer
	 * @param stringBuilder to print to
	 * @param level         the level of the list
	 * @param indent        the number of spaces before each line
	 * @param values        the values
	 * @param valuesOffset  the offset of the first value
	 */

	public void tagLengthWithExternalValue(byte[] buffer, int offset, int limit, StringBuilder stringBuilder, int level, int indent, byte[] values, int valuesOffset) {
		TagLengthPullParser parser = new TagLengthPullParser(buffer, offset, limit - offset);
		parser.setPaddingFF(paddingFF);

		int tag;
		while((tag = parser.nextTag()) != -1) {
			int tagOffset = parser.getTagOffset();
			int tagLength = getTagLength(tag);
			int length = parser.getLength();

			printTagAndLength(buffer, tagOffset, tagLength, stringBuilder, level, indent);

			if(length > values.length - valuesOffset) {
				// not enough bytes for the value
				stringBuilder.append(MALFORMED);
				stringBuilder.append('\n');
				return;
			}

			ByteArrayKey key = new ByteArrayKey(buffer, tagOffset, tagLength);
			String description = tags.get(key);
			if(description != null)  {
				stringBuilder.append("-- ");
				stringBuilder.append(description);
			}
			stringBuilder.append(':');

			stringBuilder.append('\n');
			
			for(int i = 0; i < indent; i++) {
				stringBuilder.append(' ');
			}
			for(int i = 0; i < level * 3 + tagLength * 3 + 3; i++) {
				stringBuilder.append(' ');
			}

			for(int i = 0; i < length; i++) {
				stringBuilder.append(String.format("%02X", values[valuesOffset + i]));
				stringBuilder.append(' ');
			}
			stringBuilder.setLength(stringBuilder.length() - 1);

			stringBuilder.append('\n');

			TagValuePrettyPrinter tagValuePrettyPrinter = this.values.get(key);
			if(tagValuePrettyPrinter != null) {
				tagValuePrettyPrinter.append(values, valuesOffset, length, stringBuilder, indent + level * 3 + tagLength * 3 + 3);
			}
			
			valuesOffset += length;
		}

		if(parser.isMalformed()) {
			malformed(buffer, parser.getTagOffset(), limit, stringBuilder, level, indent);
		}
	}

	// the number of bytes of a tag, which is its bytes, from the first, which is not 00 (that is padding)
	private static int getTagLength(int tag) {
		return 4 - Integer.numberOfLeadingZeros(tag) / 8;
	}

	// the tag and the first byte of its length, which follows it
	private static void printTagAndLength(byte[] buffer, int tagOffset, int tagLength, StringBuilder stringBuilder, int level, int indent) {
		for(int i = 0; i < indent; i++) {
			stringBuilder.append(' ');
		}
		for(int i = 0; i < level * 3; i++) {
			stringBuilder.append(' ');
		}
		for(int i = tagOffset; i <= tagOffset + tagLength; i++) {
			stringBuilder.append(String.format("%02X", buffer[i]));
			stringBuilder.append(' ');
		}
	}

	// the bytes from where the parser stopped at malformed data, which it did not return, up to the end of the level
	private static void malformed(byte[] buffer, int offset, int limit, StringBuilder stringBuilder, int level, int indent) {
		for(int i = 0; i < indent; i++) {
			stringBuilder.append(' ');
		}
		for(int i = 0; i < level * 3; i++) {
			stringBuilder.append(' ');
		}
		for(int i = offset; i < limit; i++) {
			stringBuilder.append(String.format("%02X", buffer[i]));
			stringBuilder.append(' ');
		}
		stringBuilder.append(MALFORMED);
		stringBuilder.append('\n');
	}

}
