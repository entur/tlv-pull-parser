package no.entur.tlv.utils;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

// https://stackoverflow.com/questions/58299515/read-emv-data-from-mastercard-visa-debit-credit-card

public class TlvPrettyPrinter {

	/** Marks a tag where the parsers stop, as it is cut off or longer than 4 bytes. */
	public static final String MALFORMED_TAG = "[malformed tag]";

	/** Marks a length where the parsers stop, as it is cut off, past the end, too long, or the indefinite length form. */
	public static final String MALFORMED_LENGTH = "[malformed length]";

	/**
	 * The number of constructed data objects which data objects are printed in. The content of a constructed data object
	 * which is nested deeper is printed as bytes, and marked with {@value #NESTED_TOO_DEEP}, so that data, also malformed
	 * data, cannot nest the printer until it runs out of stack. EMV and ISO/IEC 7816-4 nest a few levels.
	 */
	public static final int MAXIMUM_DEPTH = 32;

	/** Marks a constructed data object whose content is printed as bytes, as it is nested too deep, see {@link #MAXIMUM_DEPTH}. */
	public static final String NESTED_TOO_DEEP = "[nested too deep]";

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
	 * Print TLV data, also what the parsers do not return as it is malformed (see
	 * {@linkplain no.entur.tlv.parser.LenientTlvPullParser#isMalformed()}): it is printed as far as it can be read, and
	 * where the parsers stop, it is marked with {@value #MALFORMED_TAG} or {@value #MALFORMED_LENGTH}. The parsers stop at
	 * the first such data object in each level; the printer goes on:
	 * <ul>
	 * <li>after a tag of more than 4 bytes</li>
	 * <li>after a length of more than 4 bytes, if its value fits in an int</li>
	 * <li>into the content of a data object whose length is past the end of its level, up to that end</li>
	 * <li>into the content of a constructed data object of indefinite length (which ISO/IEC 7816-4 does not use), up to its
	 * end-of-contents (00 00)</li>
	 * </ul>
	 * A tag, or a length, which is cut off at the end is printed as far as it is there. A value printer (see
	 * {@linkplain Builder#withPrettyPrinter(int, TagValuePrettyPrinter)}) is not given content whose length is malformed.
	 * <p>
	 * The content of a constructed data object nested more than {@value #MAXIMUM_DEPTH} deep is printed as bytes, marked
	 * with {@value #NESTED_TOO_DEEP}.
	 *
	 * @param buffer        the data
	 * @param offset        the start of the data in the buffer
	 * @param limit         the end of the data in the buffer
	 * @param stringBuilder to print to
	 * @param level         the level of the data
	 * @param indent        the number of spaces before each line
	 */

	public void tlv(byte[] buffer, int offset, int limit, StringBuilder stringBuilder, int level, int indent) {
		tlv(buffer, offset, limit, stringBuilder, level, indent, false, 0);
	}

	/**
	 * @param endOfContents whether the data is the content of a data object of indefinite length, which ends at
	 *                      end-of-contents (00 00)
	 * @param depth         the number of constructed data objects which the data is in
	 * @return the offset after the data: the limit, or after the end-of-contents
	 */

	private int tlv(byte[] buffer, int offset, int limit, StringBuilder stringBuilder, int level, int indent, boolean endOfContents, int depth) {
		while(offset < limit) {
			if(endOfContents && offset + 1 < limit && buffer[offset] == 0x00 && buffer[offset + 1] == 0x00) {
				return offset + 2;
			}
			if(isPadding(buffer[offset])) {
				offset++;
				continue;
			}

			// after any padding
			int tagStartOffset = offset;

			int b = buffer[offset];
			offset++;

			boolean constructed = (b & 0x20) != 0;

			int tag = (b & 0xFF); /* We store the first byte including LHS nibble */
			if((b & 0x1F) == 0x1F) {
				// subsequent tag bytes; the last one has b8 = 0
				do {
					if(offset >= limit) {
						// cut off
						malformed(buffer, tagStartOffset, -1, limit, stringBuilder, level, indent);
						return limit;
					}
					b = buffer[offset];
					offset++;
					// the bytes as they are, as the parsers return the tag
					tag = (tag << 8) | (b & 0xFF);
				} while((b & 0x80) != 0);
			}

			int tagLength = offset - tagStartOffset;

			// a tag of more than 4 bytes, which the parsers do not return, as it does not fit in an int
			boolean longTag = tagLength > 4;
			if(longTag) {
				// none of the tags which are printed in another way
				tag = -1;
			}

			if(offset >= limit) {
				// not enough bytes for payload length
				malformed(buffer, tagStartOffset, tagLength, limit, stringBuilder, level, indent);
				return limit;
			}

			for(int i = 0; i < indent; i++) {
				stringBuilder.append(' ');
			}
			for(int i = 0; i < level * 3; i++) {
				stringBuilder.append(' ');
			}
			
			for(int i = tagStartOffset; i <= offset; i++) {
				stringBuilder.append(String.format("%02X", buffer[i]));
				stringBuilder.append(' ');
			}
			ByteArrayKey key = new ByteArrayKey(buffer, tagStartOffset, tagLength);
			String description = tags.get(key);
			if(description != null)  {
				stringBuilder.append('-');
				stringBuilder.append('-');
				stringBuilder.append(' ');
				stringBuilder.append(description);
				stringBuilder.append(' ');
			}
			
			TagValuePrettyPrinter tagValuePrettyPrinter = values.get(key);

			b = buffer[offset];
			offset++;

			boolean malformedLength = false;
			boolean indefiniteLength = false;
			long payloadLength = 0;

			if((b & 0xFF) == 0x80) {
				// indefinite length, which ISO/IEC 7816-4 does not use
				indefiniteLength = true;
				malformedLength = true;
			} else if ((b & 0x80) == 0x00) {
				/* short form */
				payloadLength = b;
			} else {
				/* long form */
				int count = b & 0x7F;
				if(count > limit - offset) {
					// not enough bytes for count
					marker(stringBuilder, longTag ? MALFORMED_TAG : MALFORMED_LENGTH);
					stringBuilder.append('\n');
					return limit;
				}

				for (int i = 0; i < count; i++) {
					if(payloadLength <= Integer.MAX_VALUE) {
						payloadLength = (payloadLength << 8) | (buffer[offset] & 0xFF);
					}
					offset++;
				}
				// at most 4 length bytes, as in the parsers
				malformedLength = count > 4;
			}

			int payloadOffset = offset;
			int payloadEnd;
			if(indefiniteLength) {
				payloadEnd = limit;
			} else if(payloadLength > limit - offset) {
				// past the end of the level, also if it does not fit in an int: the content is the rest of the level
				malformedLength = true;
				payloadEnd = limit;
			} else {
				payloadEnd = offset + (int)payloadLength;
			}

			if(longTag) {
				marker(stringBuilder, MALFORMED_TAG);
			} else if(malformedLength) {
				marker(stringBuilder, MALFORMED_LENGTH);
			}

			// the content of a constructed data object is printed as data objects, unless they would be nested too deep
			boolean nested = constructed && depth < MAXIMUM_DEPTH;

			if(indefiniteLength && nested) {
				stringBuilder.append('\n');
				offset = tlv(buffer, payloadOffset, limit, stringBuilder, level + tagLength + 1, indent, true, depth + 1);
				continue;
			}
			// if nested too deep, the end-of-contents of a data object of indefinite length is not looked for, so its content
			// is the rest of the level

			offset = payloadEnd;
			int contentLength = payloadEnd - payloadOffset;

			if(isTagLength(tag)) {
				stringBuilder.append('\n');
				tl(buffer, payloadOffset, payloadEnd, stringBuilder, level + tagLength + 1, indent);
			} else if(nested) {
				stringBuilder.append('\n');
				tlv(buffer, payloadOffset, payloadEnd, stringBuilder, level + tagLength + 1, indent, false, depth + 1);
			} else {
				// the content is printed as bytes: of a primitive data object, or of a constructed one nested too deep
				boolean tooDeep = constructed;
				if(tooDeep) {
					marker(stringBuilder, NESTED_TOO_DEEP);
				}

				boolean certificate = isCertificateData(tag);

				int insets = level + tagLength + 1;
				stringBuilder.append('\n');
				for(int i = 0; i < indent; i++) {
					stringBuilder.append(' ');
				}
				for(int i = 0; i < insets * 3; i++) {
					stringBuilder.append(' ');
				}

				if(!tooDeep && strings.contains(key)) {
					stringBuilder.append(new String(buffer, payloadOffset, contentLength, StandardCharsets.UTF_8));
					stringBuilder.append(' ');
				} else {
					for(int i = payloadOffset; i < payloadEnd; i++) {
						stringBuilder.append(String.format("%02X", buffer[i]));
						if(!certificate) {
							stringBuilder.append(' ');
						}
					}
				}

				stringBuilder.append('\n');

				// not with content which is cut off, or which is the rest of the level, which a value printer does not expect
				if(tagValuePrettyPrinter != null && !malformedLength && !tooDeep) {
					tagValuePrettyPrinter.append(buffer, payloadOffset, contentLength, stringBuilder, indent + insets * 3);
					stringBuilder.append('\n');
				}
			}
		}
		return limit;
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
	 * Print a tag-length list, also what the parsers do not return as it is malformed (see
	 * {@linkplain no.entur.tlv.parser.TagLengthPullParser#isMalformed()}): it is printed as far as it can be read, and
	 * where the parsers stop, it is marked with {@value #MALFORMED_TAG} or {@value #MALFORMED_LENGTH}. The parsers stop at
	 * the first such pair; the printer goes on after a tag of more than 4 bytes, and after a length of more than 4 bytes
	 * or which does not fit in an int. A tag, or a length, which is cut off at the end is printed as far as it is there.
	 *
	 * @param buffer        the data
	 * @param offset        the start of the data in the buffer
	 * @param limit         the end of the data in the buffer
	 * @param stringBuilder to print to
	 * @param level         the level of the data
	 * @param indent        the number of spaces before each line
	 */

	public void tl(byte[] buffer, int offset, int limit, StringBuilder stringBuilder, int level, int indent) {
		while(offset < limit) {
			if(isPadding(buffer[offset])) {
				offset++;
				continue;
			}

			// after any padding
			int tagStartOffset = offset;

			int b = buffer[offset];
			offset++;

			if((b & 0x1F) == 0x1F) {
				// subsequent tag bytes; the last one has b8 = 0
				do {
					if(offset >= limit) {
						// cut off
						malformed(buffer, tagStartOffset, -1, limit, stringBuilder, level, indent);
						return;
					}
					b = buffer[offset];
					offset++;
				} while((b & 0x80) != 0);
			}

			int tagLength = offset - tagStartOffset;

			// a tag of more than 4 bytes, which the parsers do not return, as it does not fit in an int
			boolean longTag = tagLength > 4;

			if(offset >= limit) {
				// not enough bytes for payload length
				malformed(buffer, tagStartOffset, tagLength, limit, stringBuilder, level, indent);
				return;
			}

			for(int i = 0; i < indent; i++) {
				stringBuilder.append(' ');
			}
			for(int i = 0; i < level * 3; i++) {
				stringBuilder.append(' ');
			}
			for(int i = tagStartOffset; i <= offset; i++) {
				stringBuilder.append(String.format("%02X", buffer[i]));
				stringBuilder.append(' ');
			}
			ByteArrayKey key = new ByteArrayKey(buffer, tagStartOffset, tagLength);
			String description = tags.get(key);
			if(description != null)  {
				stringBuilder.append('-');
				stringBuilder.append('-');
				stringBuilder.append(' ');
				stringBuilder.append(description);
			}

			b = buffer[offset];
			offset++;

			boolean malformedLength = false;

			// a tag-length list has a one-byte length (EMV Book 3, 5.4), so 80 is 128 rather than the indefinite length form
			if((b & 0x80) != 0x00 && (b & 0xFF) != 0x80) {
				/* long form */
				int count = b & 0x7F;
				if(count > limit - offset) {
					// not enough bytes for count
					marker(stringBuilder, longTag ? MALFORMED_TAG : MALFORMED_LENGTH);
					stringBuilder.append('\n');
					return;
				}

				long length = 0;
				for (int i = 0; i < count; i++) {
					if(length <= Integer.MAX_VALUE) {
						length = (length << 8) | (buffer[offset] & 0xFF);
					}
					offset++;
				}
				// at most 4 length bytes, which fit in an int, as in the parsers
				malformedLength = count > 4 || length > Integer.MAX_VALUE;
			}

			if(longTag) {
				marker(stringBuilder, MALFORMED_TAG);
			} else if(malformedLength) {
				marker(stringBuilder, MALFORMED_LENGTH);
			}

			stringBuilder.append('\n');
		}
	}
	
	public void tagLengthWithExternalValue(byte[] buffer, int offset, int limit, StringBuilder stringBuilder, int level, int indent, byte[] values, int valuesOffset) {
		while(offset < limit) {
			if(isPadding(buffer[offset])) {
				offset++;
				continue;
			}

			// after any padding
			int tagStartOffset = offset;

			int b = buffer[offset];
			offset++;

			if((b & 0x1F) == 0x1F) {
				// subsequent tag bytes; the last one has b8 = 0
				do {
					if(offset >= limit) {
						// cut off
						malformed(buffer, tagStartOffset, -1, limit, stringBuilder, level, indent);
						return;
					}
					if(offset - tagStartOffset == 4) {
						// tag of more than 4 bytes, which the parsers do not return, as it does not fit in an int
						malformed(buffer, tagStartOffset, -1, offset, stringBuilder, level, indent);
						return;
					}
					b = buffer[offset];
					offset++;
				} while((b & 0x80) != 0);
			}

			int tagLength = offset - tagStartOffset;

			if(offset >= limit) {
				// not enough bytes for payload length
				malformed(buffer, tagStartOffset, tagLength, limit, stringBuilder, level, indent);
				return;
			}

			for(int i = 0; i < indent; i++) {
				stringBuilder.append(' ');
			}
			for(int i = 0; i < level * 3; i++) {
				stringBuilder.append(' ');
			}
			for(int i = tagStartOffset; i <= offset; i++) {
				stringBuilder.append(String.format("%02X", buffer[i]));
				stringBuilder.append(' ');
			}
			
			int payloadLength;

			b = buffer[offset];
			offset++;

			if((b & 0xFF) == 0x80) {
				// a tag-length list has a one-byte length (EMV Book 3, 5.4), so this is 128 rather than the indefinite length form
				payloadLength = 128;
			} else
			if ((b & 0x80) == 0x00) {
				/* short form */
				payloadLength = b;
			} else {
				/* long form */
				int count = b & 0x7F;
				if(count > 4 || count > limit - offset) {
					// length does not fit in an int, or not enough bytes for count
					malformedLength(stringBuilder);
					return;
				}

				payloadLength = 0;
				for (int i = 0; i < count; i++) {
					b = buffer[offset];
					offset++;

					payloadLength <<= 8;
					payloadLength += b & 0xFF;
				}
			}
			
			if(payloadLength < 0 || payloadLength > values.length - valuesOffset) {
				// length does not fit in an int, or not enough bytes for value
				malformedLength(stringBuilder);
				return;
			}

			ByteArrayKey key = new ByteArrayKey(buffer, tagStartOffset, tagLength);
			String description = tags.get(key);
			if(description != null)  {
				stringBuilder.append('-');
				stringBuilder.append('-');
				stringBuilder.append(' ');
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

			for(int i = 0; i < payloadLength; i++) {
				stringBuilder.append(String.format("%02X", values[valuesOffset + i]));
				stringBuilder.append(' ');
			}
			stringBuilder.setLength(stringBuilder.length() - 1);

			stringBuilder.append('\n');

			TagValuePrettyPrinter tagValuePrettyPrinter = this.values.get(key);
			if(tagValuePrettyPrinter != null) {
				tagValuePrettyPrinter.append(values, valuesOffset, payloadLength, stringBuilder, indent + level * 3 + tagLength * 3 + 3);
			}
			
			valuesOffset += payloadLength;
			
		}
	}

	// padding; FF only if so set, as it is a valid first tag byte in EMV
	private boolean isPadding(byte b) {
		return b == 0x00 || (paddingFF && b == (byte) 0xFF);
	}

	/**
	 * Print a data object (or tag-length pair) whose tag is malformed, or which has no length, rather than leave it out:
	 * the bytes of it, the description of the tag if it is complete, and that it is malformed. The parsers return no tag
	 * for it, and are malformed.
	 *
	 * @param tagLength the length of the tag, or -1 if the tag is malformed: cut off, or longer than 4 bytes
	 * @param end       the end of the bytes to print
	 */

	private void malformed(byte[] buffer, int tagStartOffset, int tagLength, int end, StringBuilder stringBuilder, int level, int indent) {
		for(int i = 0; i < indent; i++) {
			stringBuilder.append(' ');
		}
		for(int i = 0; i < level * 3; i++) {
			stringBuilder.append(' ');
		}
		for(int i = tagStartOffset; i < end; i++) {
			stringBuilder.append(String.format("%02X", buffer[i]));
			stringBuilder.append(' ');
		}
		if(tagLength == -1) {
			stringBuilder.append(MALFORMED_TAG);
			stringBuilder.append('\n');
			return;
		}
		String description = tags.get(new ByteArrayKey(buffer, tagStartOffset, tagLength));
		if(description != null)  {
			stringBuilder.append("-- ");
			stringBuilder.append(description);
		}
		malformedLength(stringBuilder);
	}

	private static void malformedLength(StringBuilder stringBuilder) {
		// end the line of an element which is not printed further, so that the output stays well-formed
		marker(stringBuilder, MALFORMED_LENGTH);
		stringBuilder.append('\n');
	}

	// mark where the parsers stop, on the line of the data object
	private static void marker(StringBuilder stringBuilder, String marker) {
		if(stringBuilder.length() > 0 && stringBuilder.charAt(stringBuilder.length() - 1) != ' ') {
			stringBuilder.append(' ');
		}
		stringBuilder.append(marker);
	}

}
