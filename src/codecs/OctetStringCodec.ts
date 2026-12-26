import { BitBuffer } from '../BitBuffer.js';
import { Codec } from './Codec.js';
import type { DecodedNode } from './DecodedNode.js';
import { primitiveDecodeWithMetadata } from './DecodedNode.js';
import {
  encodeSize,
  decodeSize,
} from '../helpers.js';

export interface OctetStringConstraints {
  fixedSize?: number;
  minSize?: number;
  maxSize?: number;
  extensible?: boolean;
}

/**
 * PER unaligned OCTET STRING codec (X.691 §16).
 */
export class OctetStringCodec implements Codec<Uint8Array> {
  private readonly constraints: OctetStringConstraints;

  constructor(constraints?: OctetStringConstraints) {
    this.constraints = constraints ?? {};
  }

  encode(buffer: BitBuffer, value: Uint8Array): void {
    encodeSize(buffer, value.length, this.constraints, 'OCTET STRING length');
    buffer.writeOctets(value);
  }

  decode(buffer: BitBuffer): Uint8Array {
    return buffer.readOctets(decodeSize(buffer, this.constraints));
  }

  decodeWithMetadata(buffer: BitBuffer): DecodedNode {
    return primitiveDecodeWithMetadata(this, buffer);
  }
}
