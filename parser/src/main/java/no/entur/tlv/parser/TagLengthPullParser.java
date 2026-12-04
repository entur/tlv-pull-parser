package no.entur.tlv.parser;

import java.io.ByteArrayOutputStream;

public class TagLengthPullParser {

	private static final byte[] EMPTY = new byte[0];

	// empty until a payload is set
	protected byte[] buffer = EMPTY;
	protected int limit;
	protected int offset;
	
	protected int length;

	/** Whether parsing stopped at malformed data, rather than at the end. */
	protected boolean malformed;

	/** Whether FF is padding (ISO/IEC 7816-4), rather than the first byte of a tag (EMV). */
	protected boolean paddingFF;

	public TagLengthPullParser() {
	}

	public TagLengthPullParser(byte[] buffer) {
		this(buffer, 0, buffer.length);
	}
	
	public TagLengthPullParser(byte[] buffer, int offset, int length) {
		setPayload(buffer, offset, length);
	}

	/**
	 * Get the next tag, or -1 if no more tags are available.
	 *
	 * The value -1 is also returned if the data is malformed, see {@link #isMalformed()}: the parser then stops, so this and
	 * all later calls return -1, also if more data follows. That includes a tag longer than 4 bytes (it does not fit in an int).
	 * <br><br>
	 * The tag is its bytes as they are in the data (and as printed), so the tag 9F 81 01 is 0x9F8101. Compare with -1, not
	 * with 0: a tag of 4 bytes whose first byte is 80 or more is negative, like DF 81 82 03 (0xDF818203). No tag is -1, as
	 * the last byte of a tag has b8 = 0 (no more bytes follow).
	 *
	 * @return next tag, or -1
	 */

	public int nextTag() {
		// no length until a tag has been read
		this.length = 0;

		// padding; FF only if so set, as it is a valid first tag byte in EMV
		while(offset < limit && (buffer[offset] == 0x00 || (paddingFF && buffer[offset] == (byte) 0xFF))) {
			offset++;
		}

		if(offset >= limit) {
			return -1;
		}

		int tag = -1;
		int b = buffer[offset];
		offset++;
		if(offset >= limit) {
			// not enough bytes for payload length
			return malformed();
		}

		switch (b & 0x1F) {
		case 0x1F:
			tag = (b & 0xFF); /* We store the first byte including LHS nibble */
			b = buffer[offset];
			offset++;
			if(offset >= limit) {
				// not enough bytes for payload length
				return malformed();
			}
			while ((b & 0x80) == 0x80) {
				if((tag >>> 16) != 0) {
					// tag of more than 4 bytes, which does not fit in an int
					return malformed();
				}
				tag <<= 8;
				tag |= (b & 0xFF);
				b = buffer[offset];
				offset++;
				if(offset >= limit) {
					// not enough bytes for payload length
					return malformed();
				}
			}
			tag <<= 8;
			tag |= (b & 0xFF);
			/*
			 * Byte with MSB not set is last byte of
			 * tag...
			 */
			break;
		default:
			tag = (b & 0xFF);
			break;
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
				return malformed();
			}

			payloadLength = 0;
			for (int i = 0; i < count; i++) {
				b = buffer[offset] & 0xFF;
				offset++;

				payloadLength <<= 8;
				payloadLength += b & 0xFF;
			}
			if(payloadLength < 0) {
				// length does not fit in an int
				return malformed();
			}
		}
		this.length = payloadLength;

		return tag;
	}

	private int malformed() {
		malformed = true;
		// stop: the rest cannot be told apart from the malformed pair
		offset = limit;
		return -1;
	}

	/**
	 * Whether the data is malformed: {@link #nextTag()} returned -1 not because there are no more tag-length pairs, but
	 * because the next one is not complete or cannot be returned. That is a tag or length which is cut off, a tag of more
	 * than 4 bytes, or a length which does not fit in an int. Also when {@link #writeTagsToStream(ByteArrayOutputStream)}
	 * stopped at a pair which is not complete.
	 * <br><br>
	 * This stays true until a payload is set, or for a child parser, until it is given another payload.
	 *
	 * @return true if the parser stopped at malformed data, false if at the end of the data or not yet stopped
	 */

	public boolean isMalformed() {
		return malformed;
	}

	public byte[] getBuffer() {
		return buffer;
	}

	public int getLength() {
		return length;
	}

	public void setPayload(byte[] bytes, int offset, int length) {
		this.buffer = bytes;
		this.offset = offset;
		this.limit = offset + length;

		// no length until a tag has been read
		this.length = 0;

		this.malformed = false;
	}

	/**
	 * Set whether 'FF' bytes before, between and after tag-length pairs are padding, like '00' bytes, as in ISO/IEC 7816-4.
	 * By default 'FF' is the first byte of a tag, as in EMV. See {@link LenientTlvPullParser#setPaddingFF(boolean)}.
	 * <br><br>
	 * The setting is kept when a payload is set.
	 *
	 * @param paddingFF true if 'FF' is padding (ISO/IEC 7816-4), false if it is the first byte of a tag (EMV)
	 */

	public void setPaddingFF(boolean paddingFF) {
		this.paddingFF = paddingFF;
	}

	/**
	 * Whether 'FF' bytes before, between and after tag-length pairs are padding, see {@link #setPaddingFF(boolean)}.
	 *
	 * @return true if 'FF' is padding, false if it is the first byte of a tag
	 */

	public boolean isPaddingFF() {
		return paddingFF;
	}

	/**
	 * Write the tags (without lengths) of the remaining tag-length pairs to a stream. <code>00</code> padding before a
	 * tag is skipped, and <code>FF</code> padding if so set (see {@link #setPaddingFF(boolean)}). Stops at the first
	 * incomplete pair, which makes the parser malformed (see {@link #isMalformed()}).
	 * <p>
	 * This consumes the parser: the rest of the payload is read, so {@link #nextTag()} returns -1 and
	 * {@link #getLength()} returns 0 afterwards, until a new payload is set.
	 *
	 * @param bout stream to write to
	 * @return number of tags written
	 */
	public int writeTagsToStream(ByteArrayOutputStream bout) {
		// no tag is current after this
		this.length = 0;

		int tagCount = 0;
		while(true) {
			// skip padding; FF only if so set, as it is a valid first tag byte in EMV (FF60, FF8106)
			while(offset < limit && (buffer[offset] == 0x00 || (paddingFF && buffer[offset] == (byte) 0xFF))) {
				offset++;
			}

			if(offset >= limit) {
				return tagCount;
			}

			int startOffset = offset;

			int b = buffer[offset];
			offset++;
			if(offset >= limit) {
				// not enough bytes for payload length
				malformed();
				return tagCount;
			}

			switch (b & 0x1F) {
			case 0x1F:
				b = buffer[offset];
				offset++;
				if(offset >= limit) {
					// not enough bytes for payload length
					malformed();
					return tagCount;
				}
				while ((b & 0x80) == 0x80) {
					b = buffer[offset];
					offset++;
					if(offset >= limit) {
						// not enough bytes for payload length
						malformed();
						return tagCount;
					}
				}
				break;
			default:
				break;
			}

			int endOffset = offset;

			b = buffer[offset];
			offset++;

			if ((b & 0x80) != 0x00) {
				/* long form */
				int count = b & 0x7F;
				offset += count;
			}
			if(offset > limit) {
				// not enough bytes for the length; leave the parser at the end
				malformed();
				return tagCount;
			}
			bout.write(buffer, startOffset, endOffset - startOffset);
			tagCount++;
		}		
	}

	public void setPayload(byte[] bytes) {
		setPayload(bytes, 0, bytes.length);
	}
	
	/**
	 * Set the array. The parser is empty until an offset and a length is set.
	 *
	 * @param bytes new buffer
	 */

	protected void setPayloadBuffer(byte[] bytes) {
		// the previous offset and limit do not apply to the new buffer
		setPayload(bytes, 0, 0);
	}
	
	protected void setPayloadOffsetLength(int offset, int length) {
		this.offset = offset;
		this.limit = offset + length;

		// no length until a tag has been read
		this.length = 0;

		this.malformed = false;
	}
	
	
}
