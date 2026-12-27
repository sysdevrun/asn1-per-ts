import { BitBuffer } from './BitBuffer.js';
import type { Codec } from './codecs/Codec.js';
import { isRawBytes } from './RawBytes.js';

/**
 * Number of bits needed to encode a constrained whole number with range (max - min + 1).
 * Returns 0 when range is 1 (single value, zero bits needed).
 */
export function constrainedWholeNumberBitCount(min: number, max: number): number {
  if (min > max) throw new Error(`Invalid constraint: min=${min} > max=${max}`);
  if (max - min < 0x100000000) {
    return max === min ? 0 : 32 - Math.clz32(max - min);
  }
  if (!Number.isSafeInteger(min) || !Number.isSafeInteger(max)) {
    throw new Error(`Range ${min}..${max} has a bound beyond 2^53, which is not supported`);
  }
  return (BigInt(max) - BigInt(min)).toString(2).length;
}

/**
 * Encode a constrained whole number (X.691 §10.5).
 * Encodes (value - min) in ceil(log2(range)) bits.
 */
export function encodeConstrainedWholeNumber(
  buf: BitBuffer, value: number, min: number, max: number
): void {
  if (value < min || value > max) {
    throw new Error(`Value ${value} out of constrained range [${min}, ${max}]`);
  }
  const bitCount = constrainedWholeNumberBitCount(min, max);
  if (bitCount === 0) return;
  if (bitCount <= 32) {
    buf.writeBits(value - min, bitCount);
    return;
  }
  const offset = BigInt(value) - BigInt(min);
  buf.writeBits(Number(offset >> 32n), bitCount - 32);
  buf.writeBits(Number(offset & 0xffffffffn), 32);
}

/**
 * Decode a constrained whole number (X.691 §10.5).
 */
export function decodeConstrainedWholeNumber(
  buf: BitBuffer, min: number, max: number
): number {
  const bitCount = constrainedWholeNumberBitCount(min, max);
  if (bitCount === 0) return min;
  if (bitCount <= 32) return buf.readBits(bitCount) + min;
  const high = BigInt(buf.readBits(bitCount - 32));
  const low = BigInt(buf.readBits(32));
  return Number((high << 32n) + low + BigInt(min));
}

/**
 * Encode an unconstrained length determinant (X.691 §10.9).
 *   0..127:       0 + 7-bit value
 *   128..16383:   10 + 14-bit value
 *   >=16384:      fragmented (11 + 6-bit fragment count, each fragment is 16K items)
 */
export function encodeUnconstrainedLength(buf: BitBuffer, length: number): void {
  if (length < 0) throw new Error(`Length must be non-negative, got ${length}`);
  if (length < 128) {
    buf.writeBit(0);
    buf.writeBits(length, 7);
  } else if (length < 16384) {
    buf.writeBit(1);
    buf.writeBit(0);
    buf.writeBits(length, 14);
  } else {
    // Fragmented encoding is complex; for practical use we support up to 16383
    // For larger values, encode as fragmented
    throw new Error(`Length ${length} >= 16384 requires fragmented encoding (not yet supported)`);
  }
}

/**
 * Decode an unconstrained length determinant (X.691 §10.9).
 */
export function decodeUnconstrainedLength(buf: BitBuffer): number {
  const firstBit = buf.readBit();
  if (firstBit === 0) {
    return buf.readBits(7);
  }
  const secondBit = buf.readBit();
  if (secondBit === 0) {
    return buf.readBits(14);
  }
  throw new Error('Fragmented length determinant decoding not yet supported');
}

/**
 * Encode a constrained length determinant (X.691 §10.9.4).
 * With an upper bound below 64K the length is a constrained whole number, which
 * takes zero bits for a single possible value. From 64K up the bounds are ignored.
 */
export function encodeConstrainedLength(
  buf: BitBuffer, length: number, min: number, max: number
): void {
  if (length < min || length > max) {
    throw new Error(`Length ${length} out of range [${min}, ${max}]`);
  }
  if (max < 65536) {
    encodeConstrainedWholeNumber(buf, length, min, max);
  } else {
    encodeUnconstrainedLength(buf, length);
  }
}

/**
 * Decode a constrained length determinant.
 */
export function decodeConstrainedLength(
  buf: BitBuffer, min: number, max: number
): number {
  if (max < 65536) {
    return decodeConstrainedWholeNumber(buf, min, max);
  }
  return decodeUnconstrainedLength(buf);
}

/** SIZE constraint of a string or list. `fixedSize` stands for equal bounds. */
export interface SizeConstraints {
  fixedSize?: number;
  minSize?: number;
  maxSize?: number;
  extensible?: boolean;
}

function sizeBounds(size: SizeConstraints): { min: number; max: number; extensible: boolean } {
  const constrained =
    size.fixedSize !== undefined || size.minSize !== undefined || size.maxSize !== undefined;
  return {
    min: size.fixedSize ?? size.minSize ?? 0,
    max: size.fixedSize ?? size.maxSize ?? Infinity,
    extensible: constrained && size.extensible === true,
  };
}

/** Throw unless `count` satisfies the constraint. */
export function checkSize(count: number, size: SizeConstraints, what: string): void {
  const { min, max } = sizeBounds(size);
  if (count >= min && count <= max) return;
  throw new Error(
    size.fixedSize !== undefined
      ? `${what} ${count} does not match fixed size ${size.fixedSize}`
      : `${what} ${count} out of range [${min}, ${max}]`
  );
}

/**
 * Encode the extension bit and length that precede a sized value.
 * `what` names the length in the error for a count that is not allowed.
 */
export function encodeSize(
  buf: BitBuffer, count: number, size: SizeConstraints, what: string
): void {
  const { min, max, extensible } = sizeBounds(size);
  if (extensible) {
    const inRoot = count >= min && count <= max;
    buf.writeBit(inRoot ? 0 : 1);
    if (!inRoot) {
      encodeUnconstrainedLength(buf, count);
      return;
    }
  }
  checkSize(count, size, what);
  encodeConstrainedLength(buf, count, min, max);
}

/** Decode what {@link encodeSize} wrote and return the count. */
export function decodeSize(buf: BitBuffer, size: SizeConstraints): number {
  const { min, max, extensible } = sizeBounds(size);
  if (extensible && buf.readBit() === 1) {
    return decodeUnconstrainedLength(buf);
  }
  return decodeConstrainedLength(buf, min, max);
}

/**
 * Encode a normally small length (X.691 §10.9.3.4), used for the number of
 * extension additions. Unlike a normally small number, it counts from 1 and
 * falls back to a plain length above 64.
 */
export function encodeNormallySmallLength(buf: BitBuffer, length: number): void {
  if (length <= 64) {
    buf.writeBit(0);
    buf.writeBits(length - 1, 6);
  } else {
    buf.writeBit(1);
    encodeUnconstrainedLength(buf, length);
  }
}

/** Decode a normally small length. */
export function decodeNormallySmallLength(buf: BitBuffer): number {
  return buf.readBit() === 0 ? buf.readBits(6) + 1 : decodeUnconstrainedLength(buf);
}

/**
 * Bytes of a complete encoding (X.691 §10.1.3). A value that takes no bits, such
 * as NULL, still occupies one octet at the top level and inside an open type.
 */
export function toCompleteEncoding(buf: BitBuffer): Uint8Array {
  return buf.bitLength === 0 ? new Uint8Array(1) : buf.toUint8Array();
}

/**
 * Encode a normally small non-negative whole number (X.691 §10.6).
 *   value < 64:  0 + 6-bit value
 *   value >= 64: 1 + semi-constrained encoding
 */
export function encodeNormallySmallNumber(buf: BitBuffer, value: number): void {
  if (value < 0) throw new Error(`Normally small number must be non-negative, got ${value}`);
  if (value < 64) {
    buf.writeBit(0);
    buf.writeBits(value, 6);
  } else {
    buf.writeBit(1);
    encodeSemiConstrainedWholeNumber(buf, value, 0);
  }
}

/**
 * Decode a normally small non-negative whole number (X.691 §10.6).
 */
export function decodeNormallySmallNumber(buf: BitBuffer): number {
  const flag = buf.readBit();
  if (flag === 0) {
    return buf.readBits(6);
  }
  return decodeSemiConstrainedWholeNumber(buf, 0);
}

/**
 * Encode a semi-constrained whole number (X.691 §10.7).
 * Lower bound known, no upper bound.
 * Encodes (value - min) as: unconstrained length (in octets) + unsigned integer bytes.
 */
export function encodeSemiConstrainedWholeNumber(
  buf: BitBuffer, value: number, min: number
): void {
  if (value < min) {
    throw new Error(`Value ${value} below minimum ${min}`);
  }
  const offset = value - min;
  const bytes = unsignedIntToBytes(offset);
  encodeUnconstrainedLength(buf, bytes.length);
  buf.writeOctets(bytes);
}

/**
 * Decode a semi-constrained whole number (X.691 §10.7).
 */
export function decodeSemiConstrainedWholeNumber(
  buf: BitBuffer, min: number
): number {
  const len = decodeUnconstrainedLength(buf);
  const bytes = buf.readOctets(len);
  return bytesToUnsignedInt(bytes) + min;
}

/**
 * Encode an unconstrained whole number (X.691 §10.8).
 * No bounds known. Two's complement encoding.
 */
export function encodeUnconstrainedWholeNumber(
  buf: BitBuffer, value: number
): void {
  const bytes = signedIntToBytes(value);
  encodeUnconstrainedLength(buf, bytes.length);
  buf.writeOctets(bytes);
}

/**
 * Decode an unconstrained whole number (X.691 §10.8).
 */
export function decodeUnconstrainedWholeNumber(buf: BitBuffer): number {
  const len = decodeUnconstrainedLength(buf);
  const bytes = buf.readOctets(len);
  return bytesToSignedInt(bytes);
}

/** Convert unsigned integer to minimum-width big-endian byte array. */
function unsignedIntToBytes(value: number): Uint8Array {
  if (value === 0) return new Uint8Array([0]);
  const bytes: number[] = [];
  let v = value;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  return new Uint8Array(bytes);
}

/** Convert big-endian bytes to unsigned integer. */
function bytesToUnsignedInt(bytes: Uint8Array): number {
  let result = 0;
  for (let i = 0; i < bytes.length; i++) {
    result = result * 256 + bytes[i];
  }
  return result;
}

/** Convert signed integer to minimum-width big-endian two's complement byte array. */
function signedIntToBytes(value: number): Uint8Array {
  if (value === 0) return new Uint8Array([0]);
  if (value > 0) {
    const bytes = unsignedIntToBytes(value);
    // If high bit is set, prepend a zero byte
    if (bytes[0] & 0x80) {
      const result = new Uint8Array(bytes.length + 1);
      result.set(bytes, 1);
      return result;
    }
    return bytes;
  }
  // Negative value: extract bytes via arithmetic right shift
  // (dividing, because >> truncates to 32 bits)
  const bytes: number[] = [];
  let v = value;
  while (v < -1) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  bytes.unshift(v & 0xff); // leading 0xff for sign
  // Trim redundant leading 0xff bytes (sign extension)
  while (bytes.length > 1 && bytes[0] === 0xff && (bytes[1] & 0x80)) {
    bytes.shift();
  }
  return new Uint8Array(bytes);
}

/** Convert big-endian two's complement bytes to signed integer. */
function bytesToSignedInt(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const isNegative = (bytes[0] & 0x80) !== 0;
  if (!isNegative) return bytesToUnsignedInt(bytes);
  // Invert bits and add 1 to get absolute value
  const inverted = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    inverted[i] = ~bytes[i] & 0xff;
  }
  let carry = 1;
  for (let i = inverted.length - 1; i >= 0 && carry; i--) {
    const sum = inverted[i] + carry;
    inverted[i] = sum & 0xff;
    carry = sum >> 8;
  }
  return -bytesToUnsignedInt(inverted);
}

/**
 * Encode a value into the buffer: if value is a RawBytes instance,
 * write the raw bits directly; otherwise delegate to the codec.
 */
export function encodeValue(
  buffer: BitBuffer,
  codec: Codec<unknown>,
  value: unknown,
): void {
  if (isRawBytes(value)) {
    buffer.writeRawBits(value.data, value.bitLength);
  } else {
    codec.encode(buffer, value);
  }
}
