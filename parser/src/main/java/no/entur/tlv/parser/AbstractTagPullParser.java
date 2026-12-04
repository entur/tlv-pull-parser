package no.entur.tlv.parser;

/**
 * What the parsers of tag-length-value data and of tag-length lists share: the data, the padding, and reading a tag.
 */

abstract class AbstractTagPullParser {

	private static final byte[] EMPTY = new byte[0];

	// empty until data is set
	protected byte[] buffer = EMPTY;
	protected int offset;
	protected int limit;

	/** Whether parsing stopped at malformed data, rather than at the end. */
	protected boolean malformed;

	/** The offset of the tag which was read last, or of the malformed data object. */
	protected int tagOffset;

	/** Whether FF is padding (ISO/IEC 7816-4), rather than the first byte of a tag (EMV). */
	protected boolean paddingFF;

	/**
	 * Get the next tag, or -1 if there are no more tags.
	 * <br><br>
	 * The value -1 is also returned if the data is malformed, see {@link #isMalformed()}: the parser then stops, so this and
	 * all later calls return -1, also if more data follows. That includes a tag longer than 4 bytes (it does not fit in an int).
	 * <br><br>
	 * The tag is its bytes as they are in the data (and as printed), so the tag 9F 81 01 is 0x9F8101. Compare with -1, not
	 * with 0: a tag of 4 bytes whose first byte is 80 or more is negative, like DF 81 82 03 (0xDF818203). No tag is -1, as
	 * the last byte of a tag has b8 = 0 (no more bytes follow).
	 *
	 * @return next tag, or -1
	 */

	public abstract int nextTag();

	/**
	 * Skip any padding, and read the tag after it, so that the offset is at the length of the tag.
	 *
	 * @return the tag, its bytes as they are, or -1 at the end of the data, or if the tag is malformed (cut off, longer than
	 *         4 bytes, or without a length after it), see {@link #isMalformed()}
	 */

	protected int readTag() {
		if(malformed) {
			// stopped, at the malformed data object
			return -1;
		}

		// padding; FF only if so set, as it is a valid first tag byte in EMV
		while(offset < limit && (buffer[offset] == 0x00 || (paddingFF && buffer[offset] == (byte) 0xFF))) {
			offset++;
		}

		tagOffset = offset;

		if(offset >= limit) {
			return -1;
		}

		int b = buffer[offset];
		offset++;

		int tag = b & 0xFF;
		if((b & 0x1F) == 0x1F) {
			// subsequent bytes, up to and including the first with b8 = 0 (no more bytes follow)
			do {
				if(offset >= limit) {
					// cut off
					return malformed();
				}
				if((tag >>> 24) != 0) {
					// tag of more than 4 bytes, which does not fit in an int
					return malformed();
				}
				b = buffer[offset];
				offset++;

				tag = (tag << 8) | (b & 0xFF);
			} while((b & 0x80) != 0);
		}

		if(offset >= limit) {
			// not enough bytes for the length
			return malformed();
		}
		return tag;
	}

	/**
	 * Stop at malformed data: what follows cannot be told apart from what is malformed.
	 *
	 * @return -1
	 */

	protected int malformed() {
		malformed = true;
		offset = limit;
		return -1;
	}

	/**
	 * Whether the data is malformed: {@link #nextTag()} returned -1 not because there are no more tags, but because the
	 * next data object (or tag-length pair) is not complete or cannot be returned. That is a tag, length or payload which is
	 * cut off, a tag of more than 4 bytes, a length which does not fit in an int, or, in tag-length-value data, the
	 * indefinite length form.
	 * <br><br>
	 * This stays true until data is set, or for a child parser, until it is given another payload. A child parser is
	 * malformed on its own: malformed data in a payload does not make its parent malformed.
	 *
	 * @return true if the parser stopped at malformed data, false if at the end of the data or not yet stopped
	 */

	public boolean isMalformed() {
		return malformed;
	}

	/**
	 * The offset in the buffer of the tag which {@link #nextTag()} returned last, after any padding before it. Together
	 * with the tag, which is its bytes, it says where the data object (or tag-length pair) is in the buffer.
	 * <br><br>
	 * After {@link #nextTag()} returned -1 for malformed data (see {@link #isMalformed()}), it is the offset of the
	 * malformed data object, which was not returned; at the end of the data, it is the end. Before the first tag, it is the
	 * start of the data.
	 *
	 * @return the offset of the tag
	 */

	public int getTagOffset() {
		return tagOffset;
	}

	/**
	 * Set whether 'FF' bytes before, between and after data objects (or tag-length pairs) are padding, like '00' bytes.
	 * ISO/IEC 7816-4 (section 5.2.2) allows both as padding, and 'FF' is not a valid first byte of a tag there. EMV allows
	 * only '00' (Book 3, Annex B), and has tags which start with 'FF' (like FF60 and FF8105), so by default 'FF' is the
	 * first byte of a tag.
	 * <br><br>
	 * The setting is kept when data is set.
	 *
	 * @param paddingFF true if 'FF' is padding (ISO/IEC 7816-4), false if it is the first byte of a tag (EMV)
	 */

	public void setPaddingFF(boolean paddingFF) {
		this.paddingFF = paddingFF;
	}

	/**
	 * Whether 'FF' bytes before, between and after data objects (or tag-length pairs) are padding, see
	 * {@link #setPaddingFF(boolean)}.
	 *
	 * @return true if 'FF' is padding, false if it is the first byte of a tag
	 */

	public boolean isPaddingFF() {
		return paddingFF;
	}

	public byte[] getBuffer() {
		return buffer;
	}

}
