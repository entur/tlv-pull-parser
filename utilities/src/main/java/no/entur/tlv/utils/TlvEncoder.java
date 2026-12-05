package no.entur.tlv.utils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Objects;

/**
 * Minimal BER-TLV (ISO/IEC 7816-4 / EMV) encoder using definite-form lengths.
 * <p>
 * Tags use the same {@code int} representation as {@link no.entur.tlv.parser.LenientTlvPullParser} and
 * {@link no.entur.tlv.parser.TagLengthPullParser}: the tag bytes packed as they appear in the data (1 to 4 bytes), for
 * example {@code 0x5A}, {@code 0x9F02}, {@code 0xDF8101}, or {@code 0xDF818203} (negative as a signed 32-bit
 * {@code int}).
 */

public final class TlvEncoder {

	private TlvEncoder() {
	}

	/**
	 * Validate a BER-TLV tag and return its encoded size in bytes (1 to 4).
	 * <p>
	 * A valid tag is non-zero and conforms to BER-TLV multi-byte tag framing: a 1-byte tag must not have its low 5 bits
	 * all set ({@code (first & 0x1F) != 0x1F}), whereas a 2- to 4-byte tag must have {@code (first & 0x1F) == 0x1F},
	 * non-zero bits 7 to 1 in the second byte ({@code (second & 0x7F) != 0}), bit 8 set on all intermediate bytes, and
	 * bit 8 cleared on the final byte.
	 *
	 * @param tag tag bytes packed into an {@code int}
	 * @return encoded tag length in bytes (1 to 4)
	 * @throws IllegalArgumentException if {@code tag} is not a valid 1- to 4-byte BER-TLV tag
	 */

	public static int encodedTagLength(int tag) {
		if(tag == 0) {
			throw new IllegalArgumentException("Invalid BER-TLV tag: 0x0");
		}
		int tagLength = 4 - Integer.numberOfLeadingZeros(tag) / 8;
		int first = (tag >>> ((tagLength - 1) * 8)) & 0xFF;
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

	/**
	 * Validate a definite-form BER-TLV length and return its minimal encoded size in bytes (1 to 5).
	 *
	 * @param length payload length in bytes (must be {@code >= 0})
	 * @return encoded length size in bytes (1 for 0..127, 2 for 128..255, 3 for 256..65535, 4 for 65536..16777215, 5 otherwise)
	 * @throws IllegalArgumentException if {@code length} is negative
	 */

	public static int encodedLengthSize(int length) {
		if(length < 0) {
			throw new IllegalArgumentException("Length must not be negative: " + length);
		}
		if(length <= 0x7F) {
			return 1;
		}
		if(length <= 0xFF) {
			return 2;
		}
		if(length <= 0xFFFF) {
			return 3;
		}
		if(length <= 0xFFFFFF) {
			return 4;
		}
		return 5;
	}

	/**
	 * Encode an empty BER-TLV data object (length 0).
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @return encoded tag followed by a zero length byte
	 * @throws IllegalArgumentException if {@code tag} is invalid
	 */

	public static byte[] encode(int tag) {
		int tagSize = encodedTagLength(tag);
		byte[] encoded = new byte[tagSize + 1];
		writeTag(encoded, 0, tag, tagSize);
		encoded[tagSize] = 0;
		return encoded;
	}

	/**
	 * Encode a BER-TLV data object.
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value payload bytes
	 * @return encoded TLV bytes
	 * @throws NullPointerException if {@code value} is null
	 * @throws IllegalArgumentException if {@code tag} is invalid or the encoded size exceeds {@link Integer#MAX_VALUE}
	 */

	public static byte[] encode(int tag, byte[] value) {
		Objects.requireNonNull(value, "value");
		return encode(tag, value, 0, value.length);
	}

	/**
	 * Encode a BER-TLV data object from a slice of a byte array.
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value array containing the payload bytes
	 * @param offset start offset of the payload in {@code value}
	 * @param length number of payload bytes to encode
	 * @return encoded TLV bytes
	 * @throws NullPointerException if {@code value} is null
	 * @throws IndexOutOfBoundsException if {@code offset} or {@code length} is out of range for {@code value}
	 * @throws IllegalArgumentException if {@code tag} is invalid or the encoded size exceeds {@link Integer#MAX_VALUE}
	 */

	public static byte[] encode(int tag, byte[] value, int offset, int length) {
		Objects.requireNonNull(value, "value");
		checkRange(value, offset, length);
		int tagSize = encodedTagLength(tag);
		int lengthSize = encodedLengthSize(length);
		int headerSize = tagSize + lengthSize;
		if(length > Integer.MAX_VALUE - headerSize) {
			throw new IllegalArgumentException("Encoded TLV size exceeds Integer.MAX_VALUE");
		}
		byte[] encoded = new byte[headerSize + length];
		int pos = writeTag(encoded, 0, tag, tagSize);
		pos = writeLength(encoded, pos, length);
		if(length > 0) {
			System.arraycopy(value, offset, encoded, pos, length);
		}
		return encoded;
	}

	/**
	 * Encode a BER-TLV data object whose payload is the concatenation of the supplied byte arrays, typically used for
	 * constructed (nested) TLV objects.
	 *
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param values payload parts to concatenate in order
	 * @return encoded TLV bytes
	 * @throws NullPointerException if {@code values} or any element is null
	 * @throws IllegalArgumentException if {@code tag} is invalid or the encoded size exceeds {@link Integer#MAX_VALUE}
	 */

	public static byte[] encode(int tag, byte[]... values) {
		Objects.requireNonNull(values, "values");
		int tagSize = encodedTagLength(tag);
		int totalLength = 0;
		for(byte[] value : values) {
			Objects.requireNonNull(value, "values element");
			if(value.length > Integer.MAX_VALUE - totalLength) {
				throw new IllegalArgumentException("Combined payload length exceeds Integer.MAX_VALUE");
			}
			totalLength += value.length;
		}
		int lengthSize = encodedLengthSize(totalLength);
		int headerSize = tagSize + lengthSize;
		if(totalLength > Integer.MAX_VALUE - headerSize) {
			throw new IllegalArgumentException("Encoded TLV size exceeds Integer.MAX_VALUE");
		}
		byte[] encoded = new byte[headerSize + totalLength];
		int pos = writeTag(encoded, 0, tag, tagSize);
		pos = writeLength(encoded, pos, totalLength);
		for(byte[] value : values) {
			if(value.length > 0) {
				System.arraycopy(value, 0, encoded, pos, value.length);
				pos += value.length;
			}
		}
		return encoded;
	}

	/**
	 * Write a BER-TLV data object to a {@link ByteArrayOutputStream}. All arguments are validated before writing.
	 *
	 * @param out destination stream
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value payload bytes
	 * @throws NullPointerException if {@code out} or {@code value} is null
	 * @throws IllegalArgumentException if {@code tag} is invalid
	 */

	public static void write(ByteArrayOutputStream out, int tag, byte[] value) {
		Objects.requireNonNull(value, "value");
		write(out, tag, value, 0, value.length);
	}

	/**
	 * Write a BER-TLV data object from a byte array slice to a {@link ByteArrayOutputStream}. All arguments are validated
	 * before writing.
	 *
	 * @param out destination stream
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value array containing the payload bytes
	 * @param offset start offset of the payload in {@code value}
	 * @param length number of payload bytes to write
	 * @throws NullPointerException if {@code out} or {@code value} is null
	 * @throws IndexOutOfBoundsException if {@code offset} or {@code length} is out of range for {@code value}
	 * @throws IllegalArgumentException if {@code tag} is invalid
	 */

	public static void write(ByteArrayOutputStream out, int tag, byte[] value, int offset, int length) {
		Objects.requireNonNull(out, "out");
		Objects.requireNonNull(value, "value");
		checkRange(value, offset, length);
		writeTagLength(out, tag, length);
		if(length > 0) {
			out.write(value, offset, length);
		}
	}

	/**
	 * Write a BER-TLV data object to an {@link OutputStream}. All arguments are validated before writing.
	 *
	 * @param out destination stream
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value payload bytes
	 * @throws IOException if an I/O error occurs while writing to {@code out}
	 * @throws NullPointerException if {@code out} or {@code value} is null
	 * @throws IllegalArgumentException if {@code tag} is invalid
	 */

	public static void write(OutputStream out, int tag, byte[] value) throws IOException {
		Objects.requireNonNull(value, "value");
		write(out, tag, value, 0, value.length);
	}

	/**
	 * Write a BER-TLV data object from a byte array slice to an {@link OutputStream}. All arguments are validated before
	 * writing.
	 *
	 * @param out destination stream
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param value array containing the payload bytes
	 * @param offset start offset of the payload in {@code value}
	 * @param length number of payload bytes to write
	 * @throws IOException if an I/O error occurs while writing to {@code out}
	 * @throws NullPointerException if {@code out} or {@code value} is null
	 * @throws IndexOutOfBoundsException if {@code offset} or {@code length} is out of range for {@code value}
	 * @throws IllegalArgumentException if {@code tag} is invalid
	 */

	public static void write(OutputStream out, int tag, byte[] value, int offset, int length) throws IOException {
		Objects.requireNonNull(out, "out");
		Objects.requireNonNull(value, "value");
		checkRange(value, offset, length);
		writeTagLength(out, tag, length);
		if(length > 0) {
			out.write(value, offset, length);
		}
	}

	/**
	 * Write a BER-TLV tag and definite-form length (without a payload) to a {@link ByteArrayOutputStream}, for example when
	 * streaming a TLV header separately from its payload. All arguments are validated before writing.
	 * <p>
	 * Note that EMV data object lists (DOLs, EMV Book 3, 5.4) encode lengths as a single byte (0 to 255), so this method
	 * produces EMV DOL-compatible entries only for lengths 0 to 127.
	 *
	 * @param out destination stream
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param length payload length (must be {@code >= 0})
	 * @throws NullPointerException if {@code out} is null
	 * @throws IllegalArgumentException if {@code tag} is invalid or {@code length} is negative
	 */

	public static void writeTagLength(ByteArrayOutputStream out, int tag, int length) {
		Objects.requireNonNull(out, "out");
		int tagSize = encodedTagLength(tag);
		encodedLengthSize(length);
		for(int i = tagSize - 1; i >= 0; i--) {
			out.write((tag >>> (i * 8)) & 0xFF);
		}
		if(length <= 0x7F) {
			out.write(length);
		} else if(length <= 0xFF) {
			out.write(0x81);
			out.write(length);
		} else if(length <= 0xFFFF) {
			out.write(0x82);
			out.write((length >>> 8) & 0xFF);
			out.write(length & 0xFF);
		} else if(length <= 0xFFFFFF) {
			out.write(0x83);
			out.write((length >>> 16) & 0xFF);
			out.write((length >>> 8) & 0xFF);
			out.write(length & 0xFF);
		} else {
			out.write(0x84);
			out.write((length >>> 24) & 0xFF);
			out.write((length >>> 16) & 0xFF);
			out.write((length >>> 8) & 0xFF);
			out.write(length & 0xFF);
		}
	}

	/**
	 * Write a BER-TLV tag and definite-form length (without a payload) to an {@link OutputStream}, for example when
	 * streaming a TLV header separately from its payload. All arguments are validated before writing.
	 * <p>
	 * Note that EMV data object lists (DOLs, EMV Book 3, 5.4) encode lengths as a single byte (0 to 255), so this method
	 * produces EMV DOL-compatible entries only for lengths 0 to 127.
	 *
	 * @param out destination stream
	 * @param tag valid 1- to 4-byte BER-TLV tag
	 * @param length payload length (must be {@code >= 0})
	 * @throws IOException if an I/O error occurs while writing to {@code out}
	 * @throws NullPointerException if {@code out} is null
	 * @throws IllegalArgumentException if {@code tag} is invalid or {@code length} is negative
	 */

	public static void writeTagLength(OutputStream out, int tag, int length) throws IOException {
		Objects.requireNonNull(out, "out");
		int tagSize = encodedTagLength(tag);
		int lengthSize = encodedLengthSize(length);
		byte[] header = new byte[tagSize + lengthSize];
		int pos = writeTag(header, 0, tag, tagSize);
		writeLength(header, pos, length);
		out.write(header, 0, header.length);
	}

	private static void checkRange(byte[] value, int offset, int length) {
		if(offset < 0 || length < 0 || offset > value.length - length) {
			throw new IndexOutOfBoundsException("offset=" + offset + ", length=" + length + ", array.length=" + value.length);
		}
	}

	private static int writeTag(byte[] target, int pos, int tag, int tagSize) {
		for(int i = tagSize - 1; i >= 0; i--) {
			target[pos++] = (byte) (tag >>> (i * 8));
		}
		return pos;
	}

	private static int writeLength(byte[] target, int pos, int length) {
		if(length <= 0x7F) {
			target[pos++] = (byte) length;
		} else if(length <= 0xFF) {
			target[pos++] = (byte) 0x81;
			target[pos++] = (byte) length;
		} else if(length <= 0xFFFF) {
			target[pos++] = (byte) 0x82;
			target[pos++] = (byte) (length >>> 8);
			target[pos++] = (byte) length;
		} else if(length <= 0xFFFFFF) {
			target[pos++] = (byte) 0x83;
			target[pos++] = (byte) (length >>> 16);
			target[pos++] = (byte) (length >>> 8);
			target[pos++] = (byte) length;
		} else {
			target[pos++] = (byte) 0x84;
			target[pos++] = (byte) (length >>> 24);
			target[pos++] = (byte) (length >>> 16);
			target[pos++] = (byte) (length >>> 8);
			target[pos++] = (byte) length;
		}
		return pos;
	}

}
