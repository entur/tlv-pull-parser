package no.entur.tlv.serializer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Objects;

/**
 * Shared buffer management, padding mode, tag validation, and definite-form length encoding for {@link TlvSerializer}
 * and {@link TagLengthSerializer}.
 */

abstract class AbstractTagSerializer {

	static final int DEFAULT_INITIAL_CAPACITY = 64;
	static final int MAX_ARRAY_SIZE = Integer.MAX_VALUE - 8;

	byte[] buffer;
	int length;

	/** Whether FF is padding (ISO/IEC 7816-4), rather than the first byte of a tag (EMV). */
	boolean paddingFF;

	AbstractTagSerializer(int initialCapacity) {
		if(initialCapacity < 0) {
			throw new IllegalArgumentException("Initial capacity must not be negative: " + initialCapacity);
		}
		this.buffer = new byte[initialCapacity];
	}

	/**
	 * Set whether 'FF' bytes are treated as padding (ISO/IEC 7816-4, section 5.2.2) rather than as a valid first byte of a
	 * tag (EMV, Book 3, Annex B).
	 * <p>
	 * When {@code true}, tags whose first byte is {@code 0xFF} (such as {@code 0xFF60} or {@code 0xFF8105}) are rejected
	 * and padding writes emit {@code 0xFF} bytes. When {@code false} (the default), tags starting with {@code 0xFF} are
	 * allowed and padding writes emit {@code 0x00} bytes.
	 * <p>
	 * The setting is kept across {@link #reset()}.
	 *
	 * @param paddingFF true for ISO/IEC 7816-4 ('FF' padding), false for EMV ('FF' allowed as first tag byte)
	 */

	public void setPaddingFF(boolean paddingFF) {
		this.paddingFF = paddingFF;
	}

	/**
	 * Whether 'FF' bytes are treated as padding, see {@link #setPaddingFF(boolean)}.
	 *
	 * @return true if 'FF' is padding (ISO/IEC 7816-4), false if it is allowed as the first byte of a tag (EMV)
	 */

	public boolean isPaddingFF() {
		return paddingFF;
	}

	/**
	 * Return the number of bytes currently written to the buffer.
	 *
	 * @return current written length in bytes
	 */

	public int size() {
		return length;
	}

	/**
	 * Reset the serializer so its backing buffer can be reused. Keeps the {@link #isPaddingFF()} setting.
	 */

	public void reset() {
		length = 0;
	}

	/**
	 * Return a copy of the serialized bytes.
	 *
	 * @return serialized bytes
	 * @throws IllegalStateException if the serializer is in an incomplete state (for example unclosed tags)
	 */

	public byte[] toByteArray() {
		checkComplete();
		return Arrays.copyOf(buffer, length);
	}

	/**
	 * Return the backing buffer directly without copying; the serialized bytes occupy indices {@code 0} to
	 * {@code size() - 1}.
	 *
	 * @return backing buffer
	 * @throws IllegalStateException if the serializer is in an incomplete state (for example unclosed tags)
	 */

	public byte[] getBuffer() {
		checkComplete();
		return buffer;
	}

	/**
	 * Write the serialized bytes to a {@link ByteArrayOutputStream}.
	 *
	 * @param out destination stream
	 * @throws NullPointerException if {@code out} is null
	 * @throws IllegalStateException if the serializer is in an incomplete state (for example unclosed tags)
	 */

	public void writeTo(ByteArrayOutputStream out) {
		Objects.requireNonNull(out, "out");
		checkComplete();
		if(length > 0) {
			out.write(buffer, 0, length);
		}
	}

	/**
	 * Write the serialized bytes to an {@link OutputStream}.
	 *
	 * @param out destination stream
	 * @throws IOException if an I/O error occurs while writing to {@code out}
	 * @throws NullPointerException if {@code out} is null
	 * @throws IllegalStateException if the serializer is in an incomplete state (for example unclosed tags)
	 */

	public void writeTo(OutputStream out) throws IOException {
		Objects.requireNonNull(out, "out");
		checkComplete();
		if(length > 0) {
			out.write(buffer, 0, length);
		}
	}

	void checkComplete() {
		// overridden by subclasses with open-frame state
	}

	void appendRaw(byte[] bytes, int offset, int rawLength) {
		Objects.requireNonNull(bytes, "bytes");
		checkRange(bytes, offset, rawLength);
		if(rawLength > 0) {
			ensureCapacity(rawLength);
			System.arraycopy(bytes, offset, buffer, length, rawLength);
			length += rawLength;
		}
	}

	void appendPadding(int count) {
		if(count < 0) {
			throw new IllegalArgumentException("Padding count must not be negative: " + count);
		}
		if(count > 0) {
			ensureCapacity(count);
			byte pad = paddingFF ? (byte) 0xFF : 0x00;
			Arrays.fill(buffer, length, length + count, pad);
			length += count;
		}
	}

	int validateTag(int tag) {
		if(tag == 0) {
			throw new IllegalArgumentException("Invalid BER-TLV tag: 0x0");
		}
		int tagLength = 4 - Integer.numberOfLeadingZeros(tag) / 8;
		int first = (tag >>> ((tagLength - 1) * 8)) & 0xFF;
		if(paddingFF && first == 0xFF) {
			throw new IllegalArgumentException(String.format("Tag starting with 0xFF is not valid when FF padding is enabled: 0x%X", tag));
		}
		if(tagLength == 1) {
			if((first & 0x1F) == 0x1F) {
				throw new IllegalArgumentException(String.format("Invalid 1-byte BER-TLV tag: 0x%X", tag));
			}
		} else {
			if((first & 0x1F) != 0x1F) {
				throw new IllegalArgumentException(String.format("Invalid multi-byte BER-TLV tag: 0x%X", tag));
			}
			int second = (tag >>> ((tagLength - 2) * 8)) & 0xFF;
			if((second & 0x7F) == 0) {
				throw new IllegalArgumentException(String.format("Invalid multi-byte BER-TLV tag: 0x%X", tag));
			}
			for(int i = tagLength - 2; i >= 1; i--) {
				if(((tag >>> (i * 8)) & 0x80) == 0) {
					throw new IllegalArgumentException(String.format("Invalid multi-byte BER-TLV tag: 0x%X", tag));
				}
			}
			if((tag & 0x80) != 0) {
				throw new IllegalArgumentException(String.format("Invalid multi-byte BER-TLV tag: 0x%X", tag));
			}
		}
		return tagLength;
	}

	static int encodedLengthSize(int len) {
		if(len <= 0x7F) {
			return 1;
		}
		if(len <= 0xFF) {
			return 2;
		}
		if(len <= 0xFFFF) {
			return 3;
		}
		if(len <= 0xFFFFFF) {
			return 4;
		}
		return 5;
	}

	static int writeTag(byte[] target, int pos, int tag, int tagSize) {
		for(int i = tagSize - 1; i >= 0; i--) {
			target[pos++] = (byte) (tag >>> (i * 8));
		}
		return pos;
	}

	static int writeLength(byte[] target, int pos, int len) {
		if(len <= 0x7F) {
			target[pos++] = (byte) len;
		} else if(len <= 0xFF) {
			target[pos++] = (byte) 0x81;
			target[pos++] = (byte) len;
		} else if(len <= 0xFFFF) {
			target[pos++] = (byte) 0x82;
			target[pos++] = (byte) (len >>> 8);
			target[pos++] = (byte) len;
		} else if(len <= 0xFFFFFF) {
			target[pos++] = (byte) 0x83;
			target[pos++] = (byte) (len >>> 16);
			target[pos++] = (byte) (len >>> 8);
			target[pos++] = (byte) len;
		} else {
			target[pos++] = (byte) 0x84;
			target[pos++] = (byte) (len >>> 24);
			target[pos++] = (byte) (len >>> 16);
			target[pos++] = (byte) (len >>> 8);
			target[pos++] = (byte) len;
		}
		return pos;
	}

	static void checkRange(byte[] value, int offset, int valueLength) {
		if(offset < 0 || valueLength < 0 || offset > value.length - valueLength) {
			throw new IndexOutOfBoundsException("offset=" + offset + ", length=" + valueLength + ", array.length=" + value.length);
		}
	}

	void checkAdditionalSize(int headerSize, int payloadLength) {
		if(payloadLength > MAX_ARRAY_SIZE - headerSize || headerSize + payloadLength > MAX_ARRAY_SIZE - length) {
			throw new IllegalStateException("Serialized TLV size exceeds maximum buffer capacity");
		}
	}

	void ensureCapacity(int additional) {
		if(additional < 0 || additional > MAX_ARRAY_SIZE - length) {
			throw new IllegalStateException("Serialized TLV size exceeds maximum buffer capacity");
		}
		int minCapacity = length + additional;
		if(minCapacity <= buffer.length) {
			return;
		}
		int doubled = buffer.length > (MAX_ARRAY_SIZE >>> 1) ? MAX_ARRAY_SIZE : buffer.length << 1;
		int newCapacity = Math.max(minCapacity, Math.max(DEFAULT_INITIAL_CAPACITY, doubled));
		buffer = Arrays.copyOf(buffer, newCapacity);
	}

}
