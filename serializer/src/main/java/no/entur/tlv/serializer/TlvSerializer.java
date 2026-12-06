package no.entur.tlv.serializer;

import java.util.Arrays;
import java.util.Objects;

/**
 * Reusable, single-buffer BER-TLV (ISO/IEC 7816-4 / EMV) serializer using definite-form lengths — the serializing
 * counterpart to {@code LenientTlvPullParser}.
 * <p>
 * Tags use the same {@code int} representation as {@code LenientTlvPullParser}: the tag bytes packed as they appear in
 * the data (1 to 4 bytes), for example {@code 0x5A}, {@code 0x9F02}, {@code 0xDF8101}, or {@code 0xDF818203} (negative
 * as a signed 32-bit {@code int}). Tags are validated strictly according to BER-TLV rules: 1-byte tags must not have
 * low 5 bits all set, multi-byte tags must have low 5 bits all set on the first byte, nonzero bits 7–1 in the second
 * byte, continuation bit 8 set on intermediate bytes, and bit 8 cleared on the last byte. When
 * {@link #setPaddingFF(boolean) paddingFF} is {@code true} (ISO/IEC 7816-4 mode), tags starting with {@code 0xFF} are
 * rejected.
 * <p>
 * Nested (constructed) tags are written with {@link #begin(int)} and {@link #end()}, patching definite-form lengths in
 * place without intermediate byte array allocations. Instances can be reused via {@link #reset()}.
 */

public class TlvSerializer extends AbstractTagSerializer {

	private static final int DEFAULT_FRAME_CAPACITY = 8;

	private int[] frameContentStarts = new int[DEFAULT_FRAME_CAPACITY];
	private int depth;

	/**
	 * Create a new {@code TlvSerializer} with the default initial buffer capacity.
	 *
	 * @return a new serializer instance
	 */

	public static TlvSerializer newInstance() {
		return new TlvSerializer();
	}

	/**
	 * Create a {@code TlvSerializer} with the default initial buffer capacity.
	 */

	public TlvSerializer() {
		this(DEFAULT_INITIAL_CAPACITY);
	}

	/**
	 * Create a {@code TlvSerializer} with the given initial buffer capacity.
	 *
	 * @param initialCapacity initial buffer size in bytes (must be {@code >= 0})
	 * @throws IllegalArgumentException if {@code initialCapacity} is negative
	 */

	public TlvSerializer(int initialCapacity) {
		super(initialCapacity);
	}

	/**
	 * Begin a tag whose definite-form length will be computed and patched when {@link #end()} is called.
	 * <p>
	 * Subsequent writes append to this tag's payload until the matching {@link #end()}. Tags may be nested arbitrarily
	 * deeply.
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @return this serializer
	 * @throws IllegalArgumentException if {@code tag} is invalid (or starts with {@code 0xFF} when {@link #isPaddingFF()} is true)
	 */

	public TlvSerializer begin(int tag) {
		int tagSize = validateTag(tag);
		// Reserve tag bytes plus 1 optimistic length byte (patched in place on end(), shifted only if payload >= 128 bytes)
		ensureCapacity(tagSize + 1);
		if(depth == frameContentStarts.length) {
			frameContentStarts = Arrays.copyOf(frameContentStarts, frameContentStarts.length << 1);
		}
		length = writeTag(buffer, length, tag, tagSize);
		buffer[length++] = 0;
		frameContentStarts[depth++] = length;
		return this;
	}

	/**
	 * End the innermost tag opened with {@link #begin(int)} and patch its minimal definite-form length.
	 *
	 * @return this serializer
	 * @throws IllegalStateException if no tag is currently open
	 */

	public TlvSerializer end() {
		if(depth == 0) {
			throw new IllegalStateException("No open tag to end");
		}
		int contentStart = frameContentStarts[depth - 1];
		int contentLength = length - contentStart;
		int lengthSize = encodedLengthSize(contentLength);
		int lengthPos = contentStart - 1;
		if(lengthSize == 1) {
			buffer[lengthPos] = (byte) contentLength;
		} else {
			int extra = lengthSize - 1;
			ensureCapacity(extra);
			System.arraycopy(buffer, contentStart, buffer, contentStart + extra, contentLength);
			writeLength(buffer, lengthPos, contentLength);
			length += extra;
		}
		depth--;
		return this;
	}

	/**
	 * Return the number of currently open tags started with {@link #begin(int)} and not yet closed with {@link #end()}.
	 *
	 * @return current nesting depth
	 */

	public int getDepth() {
		return depth;
	}

	/**
	 * Write an empty BER-TLV data object (length 0).
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @return this serializer
	 * @throws IllegalArgumentException if {@code tag} is invalid
	 */

	public TlvSerializer writeEmpty(int tag) {
		int tagSize = validateTag(tag);
		ensureCapacity(tagSize + 1);
		length = writeTag(buffer, length, tag, tagSize);
		buffer[length++] = 0;
		return this;
	}

	/**
	 * Write a BER-TLV data object with the given payload bytes.
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value payload bytes
	 * @return this serializer
	 * @throws NullPointerException if {@code value} is null
	 * @throws IllegalArgumentException if {@code tag} is invalid
	 */

	public TlvSerializer write(int tag, byte[] value) {
		Objects.requireNonNull(value, "value");
		return write(tag, value, 0, value.length);
	}

	/**
	 * Write a BER-TLV data object from a slice of a byte array.
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value array containing the payload bytes
	 * @param offset start offset of the payload in {@code value}
	 * @param valueLength number of payload bytes to write
	 * @return this serializer
	 * @throws NullPointerException if {@code value} is null
	 * @throws IndexOutOfBoundsException if {@code offset} or {@code valueLength} is out of range for {@code value}
	 * @throws IllegalArgumentException if {@code tag} is invalid
	 */

	public TlvSerializer write(int tag, byte[] value, int offset, int valueLength) {
		Objects.requireNonNull(value, "value");
		checkRange(value, offset, valueLength);
		int tagSize = validateTag(tag);
		int lengthSize = encodedLengthSize(valueLength);
		int headerSize = tagSize + lengthSize;
		checkAdditionalSize(headerSize, valueLength);
		ensureCapacity(headerSize + valueLength);
		// copy the payload before writing the header, as value might be the backing buffer (kept from getBuffer())
		if(valueLength > 0) {
			System.arraycopy(value, offset, buffer, length + headerSize, valueLength);
		}
		length = writeTag(buffer, length, tag, tagSize);
		length = writeLength(buffer, length, valueLength);
		length += valueLength;
		return this;
	}

	/**
	 * Write a BER-TLV data object whose payload is the serialized contents of a {@link TagLengthSerializer} (for example
	 * an EMV PDOL {@code 9F38} or CDOL {@code 8C}/{@code 8D}), copying directly from its buffer without allocating an
	 * intermediate array.
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value tag-length serializer whose contents form the payload
	 * @return this serializer
	 * @throws NullPointerException if {@code value} is null
	 * @throws IllegalArgumentException if {@code tag} is invalid
	 */

	public TlvSerializer write(int tag, TagLengthSerializer value) {
		Objects.requireNonNull(value, "value");
		return write(tag, value.getBuffer(), 0, value.size());
	}

	/**
	 * Write a BER-TLV data object whose payload is the serialized contents of another completed {@link TlvSerializer},
	 * copying directly from its buffer without allocating an intermediate array.
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value completed TLV serializer whose contents form the payload (must not be {@code this})
	 * @return this serializer
	 * @throws NullPointerException if {@code value} is null
	 * @throws IllegalArgumentException if {@code tag} is invalid or {@code value == this}
	 * @throws IllegalStateException if {@code value} has unclosed tags
	 */

	public TlvSerializer write(int tag, TlvSerializer value) {
		Objects.requireNonNull(value, "value");
		if(value == this) {
			throw new IllegalArgumentException("Cannot write a TlvSerializer into itself");
		}
		return write(tag, value.getBuffer(), 0, value.size());
	}

	/**
	 * Write a BER-TLV data object with a single unsigned byte payload (0 to 255).
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value unsigned byte value (0 to 255)
	 * @return this serializer
	 * @throws IllegalArgumentException if {@code tag} is invalid or {@code value} is outside 0..255
	 */

	public TlvSerializer writeUnsignedByte(int tag, int value) {
		if(value < 0 || value > 0xFF) {
			throw new IllegalArgumentException("Unsigned byte value out of range (0..255): " + value);
		}
		int tagSize = validateTag(tag);
		ensureCapacity(tagSize + 2);
		length = writeTag(buffer, length, tag, tagSize);
		buffer[length++] = 1;
		buffer[length++] = (byte) value;
		return this;
	}

	/**
	 * Write a BER-TLV data object with a non-negative integer payload in minimal big-endian form (1 to 4 bytes).
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value non-negative integer value (0 to {@link Integer#MAX_VALUE})
	 * @return this serializer
	 * @throws IllegalArgumentException if {@code tag} is invalid or {@code value} is negative
	 */

	public TlvSerializer writeUnsignedInt(int tag, int value) {
		if(value < 0) {
			throw new IllegalArgumentException("Unsigned int value must not be negative: " + value);
		}
		int byteLength = value == 0 ? 1 : 4 - Integer.numberOfLeadingZeros(value) / 8;
		return writeUnsignedInt(tag, value, byteLength);
	}

	/**
	 * Write a BER-TLV data object with a non-negative integer payload in fixed-width big-endian form, left-padded with
	 * zero bytes.
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value non-negative integer value (0 to {@link Integer#MAX_VALUE})
	 * @param byteLength fixed payload width in bytes (must be {@code >= 1} and wide enough to represent {@code value})
	 * @return this serializer
	 * @throws IllegalArgumentException if {@code tag} is invalid, {@code value} is negative, {@code byteLength < 1}, or
	 *         {@code value} does not fit in {@code byteLength} bytes
	 */

	public TlvSerializer writeUnsignedInt(int tag, int value, int byteLength) {
		if(value < 0) {
			throw new IllegalArgumentException("Unsigned int value must not be negative: " + value);
		}
		if(byteLength < 1) {
			throw new IllegalArgumentException("Byte length must be at least 1: " + byteLength);
		}
		int minBytes = value == 0 ? 1 : 4 - Integer.numberOfLeadingZeros(value) / 8;
		if(byteLength < minBytes) {
			throw new IllegalArgumentException("Value " + value + " does not fit in " + byteLength + " byte(s)");
		}
		int tagSize = validateTag(tag);
		int lengthSize = encodedLengthSize(byteLength);
		int headerSize = tagSize + lengthSize;
		checkAdditionalSize(headerSize, byteLength);
		ensureCapacity(headerSize + byteLength);
		length = writeTag(buffer, length, tag, tagSize);
		length = writeLength(buffer, length, byteLength);
		int pad = byteLength - minBytes;
		for(int i = 0; i < pad; i++) {
			buffer[length++] = 0;
		}
		for(int i = minBytes - 1; i >= 0; i--) {
			buffer[length++] = (byte) (value >>> (i * 8));
		}
		return this;
	}

	/**
	 * Write a BER-TLV data object with a non-negative {@code long} payload in minimal big-endian form (1 to 8 bytes).
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value non-negative long value (0 to {@link Long#MAX_VALUE})
	 * @return this serializer
	 * @throws IllegalArgumentException if {@code tag} is invalid or {@code value} is negative
	 */

	public TlvSerializer writeUnsignedLong(int tag, long value) {
		if(value < 0L) {
			throw new IllegalArgumentException("Unsigned long value must not be negative: " + value);
		}
		int byteLength = value == 0L ? 1 : 8 - Long.numberOfLeadingZeros(value) / 8;
		return writeUnsignedLong(tag, value, byteLength);
	}

	/**
	 * Write a BER-TLV data object with a non-negative {@code long} payload in fixed-width big-endian form, left-padded
	 * with zero bytes.
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value non-negative long value (0 to {@link Long#MAX_VALUE})
	 * @param byteLength fixed payload width in bytes (must be {@code >= 1} and wide enough to represent {@code value})
	 * @return this serializer
	 * @throws IllegalArgumentException if {@code tag} is invalid, {@code value} is negative, {@code byteLength < 1}, or
	 *         {@code value} does not fit in {@code byteLength} bytes
	 */

	public TlvSerializer writeUnsignedLong(int tag, long value, int byteLength) {
		if(value < 0L) {
			throw new IllegalArgumentException("Unsigned long value must not be negative: " + value);
		}
		if(byteLength < 1) {
			throw new IllegalArgumentException("Byte length must be at least 1: " + byteLength);
		}
		int minBytes = value == 0L ? 1 : 8 - Long.numberOfLeadingZeros(value) / 8;
		if(byteLength < minBytes) {
			throw new IllegalArgumentException("Value " + value + " does not fit in " + byteLength + " byte(s)");
		}
		int tagSize = validateTag(tag);
		int lengthSize = encodedLengthSize(byteLength);
		int headerSize = tagSize + lengthSize;
		checkAdditionalSize(headerSize, byteLength);
		ensureCapacity(headerSize + byteLength);
		length = writeTag(buffer, length, tag, tagSize);
		length = writeLength(buffer, length, byteLength);
		int pad = byteLength - minBytes;
		for(int i = 0; i < pad; i++) {
			buffer[length++] = 0;
		}
		for(int i = minBytes - 1; i >= 0; i--) {
			buffer[length++] = (byte) (value >>> (i * 8));
		}
		return this;
	}

	/**
	 * Append pre-encoded raw bytes directly to the buffer (for example an already-encoded TLV element).
	 *
	 * @param bytes raw bytes to append
	 * @return this serializer
	 * @throws NullPointerException if {@code bytes} is null
	 */

	public TlvSerializer writeRaw(byte[] bytes) {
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

	public TlvSerializer writeRaw(byte[] bytes, int offset, int rawLength) {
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

	public TlvSerializer writePadding(int count) {
		appendPadding(count);
		return this;
	}

	@Override
	public void reset() {
		super.reset();
		depth = 0;
	}

	@Override
	void checkComplete() {
		if(depth != 0) {
			throw new IllegalStateException("Unclosed tag(s): depth=" + depth);
		}
	}

}
