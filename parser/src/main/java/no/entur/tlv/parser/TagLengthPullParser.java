package no.entur.tlv.parser;

import java.io.ByteArrayOutputStream;

/**
 * Pull-parser of tag-length lists, which have no values, like the data object lists of EMV (Book 3, 5.4).
 */

public class TagLengthPullParser extends AbstractTagPullParser {

	protected int length;

	public TagLengthPullParser() {
	}

	public TagLengthPullParser(byte[] buffer) {
		this(buffer, 0, buffer.length);
	}

	public TagLengthPullParser(byte[] buffer, int offset, int length) {
		setPayload(buffer, offset, length);
	}

	@Override
	public int nextTag() {
		// no length until a tag has been read
		this.length = 0;

		int tag = readTag();
		if(tag == -1) {
			return -1;
		}

		int payloadLength;

		int b = buffer[offset];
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
		this.tagOffset = offset;
	}

	/**
	 * Write the tags (without lengths) of the remaining tag-length pairs to a stream: the tags which {@link #nextTag()}
	 * returns, as their bytes. It stops where {@link #nextTag()} does, at the end of the data, or at malformed data (see
	 * {@link #isMalformed()}).
	 * <p>
	 * This consumes the parser: the rest of the payload is read, so {@link #nextTag()} returns -1 and
	 * {@link #getLength()} returns 0 afterwards, until a new payload is set.
	 *
	 * @param bout stream to write to
	 * @return number of tags written
	 */
	public int writeTagsToStream(ByteArrayOutputStream bout) {
		int tagCount = 0;
		int tag;
		while((tag = nextTag()) != -1) {
			// the tag is its bytes, from the first, which is not 00 (that is padding)
			int tagLength = 4 - Integer.numberOfLeadingZeros(tag) / 8;
			for(int i = tagLength - 1; i >= 0; i--) {
				bout.write(tag >>> (i * 8));
			}
			tagCount++;
		}
		return tagCount;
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
		this.tagOffset = offset;
	}


}
