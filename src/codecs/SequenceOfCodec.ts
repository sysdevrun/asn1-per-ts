import { BitBuffer } from '../BitBuffer.js';
import { Codec } from './Codec.js';
import type { DecodedNode } from './DecodedNode.js';
import {
  encodeSize,
  decodeSize,
  encodeValue,
} from '../helpers.js';

export interface SequenceOfConstraints<T = unknown> {
  /** Codec for each element in the sequence. */
  itemCodec: Codec<T>;
  fixedSize?: number;
  minSize?: number;
  maxSize?: number;
  extensible?: boolean;
}

/**
 * PER unaligned SEQUENCE OF codec (X.691 §19).
 * Encodes a length determinant followed by repeated element encodings.
 */
export class SequenceOfCodec<T = unknown> implements Codec<T[]> {
  private readonly itemCodec: Codec<T>;
  private readonly constraints: Omit<SequenceOfConstraints<T>, 'itemCodec'>;

  constructor(options: SequenceOfConstraints<T>) {
    this.itemCodec = options.itemCodec;
    this.constraints = {
      fixedSize: options.fixedSize,
      minSize: options.minSize,
      maxSize: options.maxSize,
      extensible: options.extensible,
    };
  }

  encode(buffer: BitBuffer, value: T[]): void {
    encodeSize(buffer, value.length, this.constraints, 'SEQUENCE OF: count');
    this.encodeItems(buffer, value);
  }

  decode(buffer: BitBuffer): T[] {
    return this.decodeItems(buffer, decodeSize(buffer, this.constraints));
  }

  private encodeItems(buffer: BitBuffer, items: T[]): void {
    for (const item of items) {
      encodeValue(buffer, this.itemCodec, item);
    }
  }

  decodeWithMetadata(buffer: BitBuffer): DecodedNode {
    const bitOffset = buffer.offset;
    const count = decodeSize(buffer, this.constraints);

    const items: DecodedNode[] = [];
    for (let i = 0; i < count; i++) {
      items.push(this.itemCodec.decodeWithMetadata(buffer));
    }

    const bitLength = buffer.offset - bitOffset;
    return {
      value: items,
      meta: {
        bitOffset,
        bitLength,
        rawBytes: buffer.extractBits(bitOffset, bitLength),
        codec: this,
      },
    };
  }

  private decodeItems(buffer: BitBuffer, count: number): T[] {
    const result: T[] = [];
    for (let i = 0; i < count; i++) {
      result.push(this.itemCodec.decode(buffer));
    }
    return result;
  }
}
