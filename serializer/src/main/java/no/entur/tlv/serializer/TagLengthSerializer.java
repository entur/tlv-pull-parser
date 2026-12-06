package no.entur.tlv.serializer;

import java.util.Objects;

/**
 * Reusable, single-buffer serializer of tag-length lists (without values) — the serializing counterpart to
 * {@code TagLengthPullParser}.
 * <p>
 * Tags use the same {@code int} representation as {@code TagLengthPullParser}: the tag bytes packed as they appear in
 * the data (1 to 4 bytes), for example {@code 0x95}, {@code 0x9F02}, {@code 0xFF8105}, or {@code 0xDF818203}. Tags are
 * validated strictly according to BER-TLV rules (nonzero bits 7–1 in the second byte of multi-byte tags; tags starting
 * with {@code 0xFF} rejected when {@link #setPaddingFF(boolean) paddingFF} is {@code true}).
 * <p>
 * Lengths are written in minimal BER-TLV definite form: 1 byte ({@code 0x00..0x7F}) for {@code 0..127} and long form
 * ({@code 0x81..0x84}) for {@code 128..Integer.MAX_VALUE}, matching {@code TagLengthPullParser}. For EMV data object
 * lists (DOLs such as PDOL {@code 9F38}, CDOL1 {@code 8C}, CDOL2 {@code 8D}; EMV Book 3, 5.4), lengths {@code 0..127}
 * match the single-byte DOL encoding, while lengths {@code >= 128} use BER-TLV long form rather than EMV's single-byte
 * encoding ({@code 0x80..0xFF}). Instances can be reused via {@link #reset()}.
 */

public class TagLengthSerializer extends AbstractTagSerializer {

	/**
	 * Create a new {@code TagLengthSerializer} with the default initial buffer capacity.
	 *
	 * @return a new serializer instance
	 */

	public static TagLengthSerializer newInstance() {
		return new TagLengthSerializer();
	}

	/**
	 * Create a {@code TagLengthSerializer} with the default initial buffer capacity.
	 */

	public TagLengthSerializer() {
		this(DEFAULT_INITIAL_CAPACITY);
	}

	/**
	 * Create a {@code TagLengthSerializer} with the given initial buffer capacity.
	 *
	 * @param initialCapacity initial buffer size in bytes (must be {@code >= 0})
	 * @throws IllegalArgumentException if {@code initialCapacity} is negative
	 */

	public TagLengthSerializer(int initialCapacity) {
		super(initialCapacity);
	}

	/**
	 * Write a tag-length pair using minimal BER-TLV definite-form length encoding (1 byte for {@code 0..127}, long form
	 * {@code 0x81..0x84} for {@code 128..Integer.MAX_VALUE}). For an EMV data object list, where the length is always a
	 * single byte, only lengths {@code 0..127} are valid: for example 128 is written as {@code 81 80} rather than
	 * {@code 80}.
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param declaredLength non-negative length to declare for {@code tag}
	 * @return this serializer
	 * @throws IllegalArgumentException if {@code tag} is invalid (or starts with {@code 0xFF} when {@link #isPaddingFF()}
	 *         is true) or {@code declaredLength} is negative
	 */

	public TagLengthSerializer write(int tag, int declaredLength) {
		if(declaredLength < 0) {
			throw new IllegalArgumentException("Length must not be negative: " + declaredLength);
		}
		int tagSize = validateTag(tag);
		int lengthSize = encodedLengthSize(declaredLength);
		ensureCapacity(tagSize + lengthSize);
		length = writeTag(buffer, length, tag, tagSize);
		length = writeLength(buffer, length, declaredLength);
		return this;
	}

	/**
	 * Append pre-encoded raw bytes directly to the buffer.
	 *
	 * @param bytes raw bytes to append
	 * @return this serializer
	 * @throws NullPointerException if {@code bytes} is null
	 */

	public TagLengthSerializer writeRaw(byte[] bytes) {
		Objects.requireNonNull(bytes, "bytes");
		appendRaw(bytes, 0, bytes.length);
		return this;
	}

	/**
	 * Append a slice of pre-encoded raw bytes directly to the buffer.
	 *
	 * @param bytes source array
	 * @param offset start offset in {@code bytes}
	 * @param rawLength number of bytes to append
	 * @return this serializer
	 * @throws NullPointerException if {@code bytes} is null
	 * @throws IndexOutOfBoundsException if {@code offset} or {@code rawLength} is out of range for {@code bytes}
	 */

	public TagLengthSerializer writeRaw(byte[] bytes, int offset, int rawLength) {
		appendRaw(bytes, offset, rawLength);
		return this;
	}

	/**
	 * Append {@code count} padding bytes: {@code 0xFF} when {@link #isPaddingFF()} is {@code true} (ISO/IEC 7816-4), or
	 * {@code 0x00} when {@link #isPaddingFF()} is {@code false} (EMV).
	 *
	 * @param count number of padding bytes to append (must be {@code >= 0})
	 * @return this serializer
	 * @throws IllegalArgumentException if {@code count} is negative
	 */

	public TagLengthSerializer writePadding(int count) {
		appendPadding(count);
		return this;
	}

}
