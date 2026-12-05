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

public class LenientTlvPullParser extends AbstractTagPullParser {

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

	private int payloadOffset;
	private int payloadLength;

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
	 * {@inheritDoc}
	 * <br><br>
	 * After -1, the payload is empty.
	 */

	@Override
	public int nextTag() {
		// no payload until a tag has been read
		this.payloadOffset = offset;
		this.payloadLength = 0;

		int tag = readTag();
		if(tag == -1) {
			return -1;
		}

		int payloadLength;

		int b = buffer[offset];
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

	public int getNextTagOffset() {
		return offset;
	}

	public byte[] getPayload() {
		byte[] payload = new byte[payloadLength];
		System.arraycopy(buffer, payloadOffset, payload, 0, payloadLength);
		return payload;
	}

	/**
	 * Read the payload as a single unsigned byte (0 to 255), without allocating an array.
	 * <p>
	 * Returns -1 if there is no payload, or if the payload is longer than one byte. This does not affect
	 * {@link #isMalformed()}.
	 *
	 * @return the unsigned byte value (0 to 255), or -1 if the payload length is not 1
	 */

	public int getPayloadAsUnsignedByte() {
		if(payloadLength != 1) {
			return -1;
		}
		return buffer[payloadOffset] & 0xFF;
	}

	/**
	 * Read the payload as a big-endian unsigned integer which fits in a non-negative {@code int} (0 to
	 * {@link Integer#MAX_VALUE}), without allocating an array. Leading zero bytes are allowed.
	 * <p>
	 * Returns -1 if the payload is empty, or if its value exceeds {@link Integer#MAX_VALUE}. This does not affect
	 * {@link #isMalformed()}.
	 *
	 * @return the non-negative integer value, or -1 if the payload is empty or overflows {@link Integer#MAX_VALUE}
	 */

	public int getPayloadAsUnsignedInt() {
		if(payloadLength == 0) {
			return -1;
		}
		int value = 0;
		int end = payloadOffset + payloadLength;
		for(int i = payloadOffset; i < end; i++) {
			if(value > (Integer.MAX_VALUE >>> 8)) {
				return -1;
			}
			value = (value << 8) | (buffer[i] & 0xFF);
		}
		return value;
	}

	/**
	 * Read the payload as a big-endian unsigned integer which fits in a non-negative {@code long} (0 to
	 * {@link Long#MAX_VALUE}), without allocating an array. Leading zero bytes are allowed.
	 * <p>
	 * Returns -1 if the payload is empty, or if its value exceeds {@link Long#MAX_VALUE}. This does not affect
	 * {@link #isMalformed()}.
	 *
	 * @return the non-negative long value, or -1 if the payload is empty or overflows {@link Long#MAX_VALUE}
	 */

	public long getPayloadAsUnsignedLong() {
		if(payloadLength == 0) {
			return -1L;
		}
		long value = 0L;
		int end = payloadOffset + payloadLength;
		for(int i = payloadOffset; i < end; i++) {
			if(value > (Long.MAX_VALUE >>> 8)) {
				return -1L;
			}
			value = (value << 8) | (buffer[i] & 0xFFL);
		}
		return value;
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
	 * {@inheritDoc}
	 * <br><br>
	 * The setting applies to the child parsers too.
	 */

	@Override
	public void setPaddingFF(boolean paddingFF) {
		super.setPaddingFF(paddingFF);

		if(tlvPayloadParser != null) {
			tlvPayloadParser.setPaddingFF(paddingFF);
		}
		if(tagLengthPayloadParser != null) {
			tagLengthPayloadParser.setPaddingFF(paddingFF);
		}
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
