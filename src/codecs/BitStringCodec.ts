import { BitBuffer } from '../BitBuffer.js';
import { Codec } from './Codec.js';
import type { DecodedNode } from './DecodedNode.js';
import { primitiveDecodeWithMetadata } from './DecodedNode.js';
import {
  encodeSize,
  decodeSize,
} from '../helpers.js';

export interface BitStringValue {
  /** Raw bytes containing the bits (MSB-first within each byte). */
  data: Uint8Array;
  /** Actual number of valid bits. */
  bitLength: number;
}

export interface BitStringConstraints {
  fixedSize?: number;
  minSize?: number;
  maxSize?: number;
  extensible?: boolean;
}

/**
 * PER unaligned BIT STRING codec (X.691 §15).
 */
export class BitStringCodec implements Codec<BitStringValue> {
  private readonly constraints: BitStringConstraints;

  constructor(constraints?: BitStringConstraints) {
    this.constraints = constraints ?? {};
  }

  encode(buffer: BitBuffer, value: BitStringValue): void {
    if (value.data.length * 8 < value.bitLength) {
      throw new Error(
        `BIT STRING: bitLength ${value.bitLength} exceeds the ${value.data.length} bytes of data`
      );
    }
    encodeSize(buffer, value.bitLength, this.constraints, 'BIT STRING length');
    this.writeBits(buffer, value, value.bitLength);
  }

  decode(buffer: BitBuffer): BitStringValue {
    return this.readBitsValue(buffer, decodeSize(buffer, this.constraints));
  }

  private writeBits(buffer: BitBuffer, value: BitStringValue, count: number): void {
    const src = BitBuffer.from(value.data, value.bitLength);
    for (let i = 0; i < count; i++) {
      buffer.writeBit(src.readBit());
    }
  }

  private readBitsValue(buffer: BitBuffer, bitLength: number): BitStringValue {
    const byteLen = Math.ceil(bitLength / 8);
    const data = new Uint8Array(byteLen);
    const tmp = BitBuffer.alloc(byteLen);
    for (let i = 0; i < bitLength; i++) {
      tmp.writeBit(buffer.readBit());
    }
    const arr = tmp.toUint8Array();
    data.set(arr);
    return { data, bitLength };
  }

  decodeWithMetadata(buffer: BitBuffer): DecodedNode {
    return primitiveDecodeWithMetadata(this, buffer);
  }
}
