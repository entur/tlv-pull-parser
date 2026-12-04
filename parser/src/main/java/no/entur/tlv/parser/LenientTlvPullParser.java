package no.entur.tlv.parser;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;

/**
 *
 * Pull-parser which allows for drilling down level by level using a child parser.
 * All child parsers work on the same byte-array instance.
 * The parser can be reused by updating the buffer / offset / length.
 */

public class LenientTlvPullParser {

	public static LenientTlvPullParser newInstance() {
		return new LenientTlvPullParser();
	}

	/**
	 *
	 * Create new and prepare it for parsing payloads to a specific depth.
	 * <br><br>
	 * Note that child parsers will be created on-demand if necessary.
	 *
	 * @param depth prepare level
	 * @return new parser
	 */

	public static LenientTlvPullParser newInstance(int depth) {
		LenientTlvPullParser root = new LenientTlvPullParser();

		LenientTlvPullParser parser = root;
		while(depth > 1) {
			parser.preparePayloadParsers();
			parser = parser.tlvPayloadParser;
			depth--;
		}

		return root;
	}

	private static final byte[] EMPTY = new byte[0];

	// empty until a buffer is set
	private byte[] buffer = EMPTY;
	private int offset;
	private int limit;
	
	private int payloadOffset;
	private int payloadLength;

	// whether parsing stopped at malformed data, rather than at the end
	private boolean malformed;

	// whether FF is padding (ISO/IEC 7816-4), rather than the first byte of a tag (EMV)
	private boolean paddingFF;

	private LenientTlvPullParser tlvPayloadParser;
	private TagLengthPullParser tagLengthPayloadParser;
	
	public LenientTlvPullParser() {
	}

	public LenientTlvPullParser(byte[] bytes) {
		setBuffer(bytes);
	}
	
	public LenientTlvPullParser(byte[] bytes, int offset, int length) {
		setBuffer(bytes, offset, length);
	}

	/**
	 * Get the next tag, or -1 if not more tags available. After -1, the payload is empty.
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
		// no payload until a tag has been read
		this.payloadOffset = offset;
		this.payloadLength = 0;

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
			// indefinite length, which ISO/IEC 7816-4 does not use
			return malformed();
		}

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
				b = buffer[offset];
				offset++;

				payloadLength <<= 8;
				payloadLength += b & 0xFF;
			}
		}

		if(payloadLength < 0 || payloadLength > limit - offset) {
			// length does not fit in an int, or not enough bytes for payload
			return malformed();
		}

		this.payloadOffset = offset;
		this.payloadLength = payloadLength;

		offset += payloadLength;

		return tag;
	}

	private int malformed() {
		malformed = true;
		// stop: the rest cannot be told apart from the payload of the malformed data object
		offset = limit;
		return -1;
	}

	/**
	 * Whether the data is malformed: {@link #nextTag()} returned -1 not because there are no more data objects, but because
	 * the next one is not complete or cannot be returned. That is a tag, length or payload which is cut off, a tag of more
	 * than 4 bytes, a length which does not fit in an int, or the indefinite length form.
	 * <br><br>
	 * This stays true until a buffer is set, or for a child parser, until it is given another payload. A child parser is
	 * malformed on its own: malformed data in a payload does not make its parent malformed.
	 *
	 * @return true if the parser stopped at malformed data, false if at the end of the data or not yet stopped
	 */

	public boolean isMalformed() {
		return malformed;
	}

	public int getNextTagOffset() {
		return offset;
	}

	public byte[] getPayload() {
		byte[] payload = new byte[payloadLength];
		System.arraycopy(buffer, payloadOffset, payload, 0, payloadLength);
		return payload;
	}

	/**
	 * Get the offset of the payload in the buffer. When there is no payload, this is the offset of the next tag.
	 *
	 * @return payload offset
	 */

	public int getBufferPayloadOffset() {
		if(payloadLength == 0) {
			// includes when no tag was returned
			return offset;
		}
		return payloadOffset;
	}
	
	public int getBufferPayloadLength() {
		return payloadLength;
	}

	public byte[] getBuffer() {
		return buffer;
	}

	public LenientTlvPullParser parseTagLengthValuePayload() {
		if(tlvPayloadParser == null) {
			tlvPayloadParser = new LenientTlvPullParser(buffer, getBufferPayloadOffset(), payloadLength);
			tlvPayloadParser.setPaddingFF(paddingFF);
		} else {
			tlvPayloadParser.setBufferOffsetLength(getBufferPayloadOffset(), payloadLength);
		}

		return tlvPayloadParser;
	}

	public TagLengthPullParser parseTagLengthPayload() {
		if(tagLengthPayloadParser == null) {
			tagLengthPayloadParser = new TagLengthPullParser(buffer, getBufferPayloadOffset(), payloadLength);
			tagLengthPayloadParser.setPaddingFF(paddingFF);
		} else {
			tagLengthPayloadParser.setPayloadOffsetLength(getBufferPayloadOffset(), payloadLength);
		}
		
		return tagLengthPayloadParser;
	}

	/**
	 *
	 * Set a payload from an APDU response.
	 *
	 * @param bytes response APDU, including to status bytes.
	 */
	
	public void setResponseApduPayload(byte[] bytes) {
		setBuffer(bytes, 0, bytes.length - 2);
	}

	public void setBuffer(byte[] bytes, int offset, int length) {
		this.buffer = bytes;
		setBufferOffsetLength(offset, length);

		// set array, but do not set offset/length on child parsers;
		// they are empty until a payload is parsed
		if(tlvPayloadParser != null) {
			tlvPayloadParser.setBuffer(bytes, 0, 0);
		}
		if(tagLengthPayloadParser != null) {
			tagLengthPayloadParser.setPayloadBuffer(bytes);
		}
	}
	public void setBuffer(byte[] bytes) {
		setBuffer(bytes, 0, bytes.length);
	}

	protected void setBufferOffsetLength(int offset, int length) {
		this.offset = offset;
		this.limit = offset + length;

		// no payload until a tag has been read
		this.payloadOffset = offset;
		this.payloadLength = 0;

		this.malformed = false;
	}

	/**
	 * Set whether 'FF' bytes before, between and after data objects are padding, like '00' bytes. ISO/IEC 7816-4 (section
	 * 5.2.2) allows both as padding, and 'FF' is not a valid first byte of a tag there. EMV allows only '00' (Book 3, Annex B),
	 * and has tags which start with 'FF' (like FF60 and FF8105), so by default 'FF' is the first byte of a tag.
	 * <br><br>
	 * The setting is kept when a buffer is set, and applies to the child parsers too.
	 *
	 * @param paddingFF true if 'FF' is padding (ISO/IEC 7816-4), false if it is the first byte of a tag (EMV)
	 */

	public void setPaddingFF(boolean paddingFF) {
		this.paddingFF = paddingFF;

		if(tlvPayloadParser != null) {
			tlvPayloadParser.setPaddingFF(paddingFF);
		}
		if(tagLengthPayloadParser != null) {
			tagLengthPayloadParser.setPaddingFF(paddingFF);
		}
	}

	/**
	 * Whether 'FF' bytes before, between and after data objects are padding, see {@link #setPaddingFF(boolean)}.
	 *
	 * @return true if 'FF' is padding, false if it is the first byte of a tag
	 */

	public boolean isPaddingFF() {
		return paddingFF;
	}

	public boolean skipTo(int targetTag) {
		do {
			int tag = nextTag();
			if(tag == -1) {
				return false;
			}
			if(tag == targetTag) {
				return true;
			}
		} while(true);
	}
	
	public LenientTlvPullParser parseTagLengthValuePayload(int skipTo) {
		int tag;
		do {
			tag = nextTag();
			if(tag == -1) {
				return null;
			}
			if(tag == skipTo) {
				return parseTagLengthValuePayload();
			}
		} while(true);
	}

	public TagLengthPullParser parseTagLengthPayload(int skipTo) {
		int tag;
		do {
			tag = nextTag();
			if(tag == -1) {
				return null;
			}
			if(tag == skipTo) {
				return parseTagLengthPayload();
			}
		} while(true);
	}

	public void writePayload(ByteArrayOutputStream out) {
		out.write(buffer, payloadOffset, payloadLength);
	}
	
	public void writePayload(OutputStream out) throws IOException {
		out.write(buffer, payloadOffset, payloadLength);
	}

	/**
	 *
	 * Initialize payload parsers
	 *
	 */

	protected void preparePayloadParsers() {
		tlvPayloadParser = new LenientTlvPullParser();
		tlvPayloadParser.setPaddingFF(paddingFF);
		tagLengthPayloadParser = new TagLengthPullParser();
		tagLengthPayloadParser.setPaddingFF(paddingFF);
	}

}
