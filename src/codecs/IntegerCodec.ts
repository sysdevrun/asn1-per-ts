import { BitBuffer } from '../BitBuffer.js';
import { Codec } from './Codec.js';
import type { DecodedNode } from './DecodedNode.js';
import { primitiveDecodeWithMetadata } from './DecodedNode.js';
import {
  constrainedWholeNumberBitCount,
  encodeConstrainedWholeNumber,
  decodeConstrainedWholeNumber,
  encodeSemiConstrainedWholeNumber,
  decodeSemiConstrainedWholeNumber,
  encodeUnconstrainedWholeNumber,
  decodeUnconstrainedWholeNumber,
} from '../helpers.js';

export interface IntegerConstraints {
  /** Lower bound (inclusive). Omit for semi-constrained or unconstrained. */
  min?: number;
  /** Upper bound (inclusive). Omit for semi-constrained or unconstrained. */
  max?: number;
  /** Whether the constraint has an extension marker (...). */
  extensible?: boolean;
}

export type IntegerConstraintType = 'constrained' | 'semi-constrained' | 'unconstrained';

/**
 * PER unaligned Integer codec (X.691 §12).
 * Supports constrained, semi-constrained, and unconstrained integers.
 */
export class IntegerCodec implements Codec<number> {
  private readonly constraints: IntegerConstraints;

  constructor(constraints?: IntegerConstraints) {
    this.constraints = constraints ?? {};
  }

  get constraintType(): IntegerConstraintType {
    const { min, max } = this.constraints;
    if (min !== undefined && max !== undefined) return 'constrained';
    if (min !== undefined) return 'semi-constrained';
    return 'unconstrained';
  }

  /** Number of bits for a constrained integer, or undefined if not fixed-width. */
  get bitWidth(): number | undefined {
    if (this.constraintType !== 'constrained') return undefined;
    return constrainedWholeNumberBitCount(this.constraints.min!, this.constraints.max!);
  }

  /** `extensible` only means something when there is a range to extend. */
  private get isExtensible(): boolean {
    const { min, max, extensible } = this.constraints;
    return extensible === true && (min !== undefined || max !== undefined);
  }

  encode(buffer: BitBuffer, value: number): void {
    const { min, max } = this.constraints;

    if (!Number.isSafeInteger(value)) {
      throw new Error(`INTEGER must be a whole number within 2^53, got ${String(value)}`);
    }

    if (this.isExtensible) {
      const inRoot = value >= (min ?? -Infinity) && value <= (max ?? Infinity);
      buffer.writeBit(inRoot ? 0 : 1);
      if (!inRoot) {
        encodeUnconstrainedWholeNumber(buffer, value);
        return;
      }
    }

    if (min !== undefined && max !== undefined) {
      encodeConstrainedWholeNumber(buffer, value, min, max);
    } else if (min !== undefined) {
      encodeSemiConstrainedWholeNumber(buffer, value, min);
    } else {
      if (max !== undefined && value > max) {
        throw new Error(`Value ${value} above maximum ${max}`);
      }
      encodeUnconstrainedWholeNumber(buffer, value);
    }
  }

  decode(buffer: BitBuffer): number {
    const { min, max } = this.constraints;

    if (this.isExtensible && buffer.readBit() === 1) {
      return decodeUnconstrainedWholeNumber(buffer);
    }

    if (min !== undefined && max !== undefined) {
      return decodeConstrainedWholeNumber(buffer, min, max);
    } else if (min !== undefined) {
      return decodeSemiConstrainedWholeNumber(buffer, min);
    } else {
      return decodeUnconstrainedWholeNumber(buffer);
    }
  }

  decodeWithMetadata(buffer: BitBuffer): DecodedNode {
    return primitiveDecodeWithMetadata(this, buffer);
  }
}
