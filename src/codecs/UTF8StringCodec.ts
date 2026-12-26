import { BitBuffer } from '../BitBuffer.js';
import { Codec } from './Codec.js';
import type { DecodedNode } from './DecodedNode.js';
import { primitiveDecodeWithMetadata } from './DecodedNode.js';
import {
  constrainedWholeNumberBitCount,
  encodeConstrainedLength,
  decodeConstrainedLength,
  encodeUnconstrainedLength,
  decodeUnconstrainedLength,
} from '../helpers.js';

export type CharStringType = 'IA5String' | 'VisibleString' | 'UTF8String';

export interface CharStringConstraints {
  /** The ASN.1 string type. */
  type: CharStringType;
  /** Permitted alphabet constraint (FROM("...")). */
  alphabet?: string;
  fixedSize?: number;
  minSize?: number;
  maxSize?: number;
  extensible?: boolean;
}

// Default alphabet ranges
const IA5_ALPHABET = Array.from({ length: 128 }, (_, i) => String.fromCharCode(i));
const VISIBLE_ALPHABET = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i));

/**
 * PER unaligned string codec for IA5String, VisibleString, and UTF8String.
 * Known-multiplier types (IA5, Visible) use a fixed number of bits per
 * character. UTF8String is encoded as UTF-8 bytes behind an unconstrained length.
 */
export class UTF8StringCodec implements Codec<string> {
  private readonly config: CharStringConstraints;
  private readonly effectiveAlphabetArray: string[];
  /** The number each character is written as, and its inverse. */
  private readonly charToCode: Map<string, number>;
  private readonly codeToChar: Map<number, string>;
  private readonly _bitsPerChar: number;
  private readonly isKnownMultiplier: boolean;

  constructor(constraints: CharStringConstraints) {
    this.config = constraints;
    this.isKnownMultiplier = constraints.type !== 'UTF8String';

    if (this.isKnownMultiplier) {
      if (constraints.alphabet) {
        this.effectiveAlphabetArray = [...constraints.alphabet].sort();
      } else if (constraints.type === 'IA5String') {
        this.effectiveAlphabetArray = IA5_ALPHABET;
      } else {
        this.effectiveAlphabetArray = VISIBLE_ALPHABET;
      }

      // Remove duplicates while preserving sorted order
      this.effectiveAlphabetArray = [...new Set(this.effectiveAlphabetArray)].sort();

      const n = this.effectiveAlphabetArray.length;
      this._bitsPerChar = n <= 1 ? 0 : Math.ceil(Math.log2(n));

      // Characters are written as their own code when every code fits in the
      // available bits, and as an index into the alphabet otherwise (X.691 30.5.4).
      const highest = this.effectiveAlphabetArray[n - 1].charCodeAt(0);
      const codesFit = highest < 2 ** this._bitsPerChar;
      this.charToCode = new Map(
        this.effectiveAlphabetArray.map((ch, i) => [ch, codesFit ? ch.charCodeAt(0) : i])
      );
    } else {
      this.effectiveAlphabetArray = [];
      this.charToCode = new Map();
      this._bitsPerChar = 8;
    }
    this.codeToChar = new Map([...this.charToCode].map(([ch, code]) => [code, ch]));
  }

  /** Bits per character for known-multiplier types. */
  get bitsPerCharacter(): number {
    return this._bitsPerChar;
  }

  /** The canonically sorted effective permitted alphabet. */
  get effectiveAlphabet(): readonly string[] {
    return this.effectiveAlphabetArray;
  }

  encode(buffer: BitBuffer, value: string): void {
    if (!this.isKnownMultiplier) {
      this.encodeAsOctets(buffer, value);
      return;
    }
    this.encodeKnownMultiplier(buffer, value);
  }

  decode(buffer: BitBuffer): string {
    if (!this.isKnownMultiplier) {
      return this.decodeAsOctets(buffer);
    }
    return this.decodeKnownMultiplier(buffer);
  }

  private encodeKnownMultiplier(buffer: BitBuffer, value: string): void {
    const chars = [...value];
    const { fixedSize, minSize, maxSize, extensible } = this.config;

    // Validate characters
    for (const ch of chars) {
      if (!this.charToCode.has(ch)) {
        throw new Error(`Character '${ch}' not in permitted alphabet`);
      }
    }

    const charLen = chars.length;

    if (fixedSize !== undefined) {
      if (extensible) {
        if (charLen === fixedSize) {
          buffer.writeBit(0);
          this.writeChars(buffer, chars);
        } else {
          buffer.writeBit(1);
          encodeUnconstrainedLength(buffer, charLen);
          this.writeChars(buffer, chars);
        }
      } else {
        if (charLen !== fixedSize) {
          throw new Error(`String length ${charLen} does not match fixed size ${fixedSize}`);
        }
        this.writeChars(buffer, chars);
      }
      return;
    }

    if (minSize !== undefined && maxSize !== undefined) {
      if (extensible) {
        if (charLen >= minSize && charLen <= maxSize) {
          buffer.writeBit(0);
          encodeConstrainedLength(buffer, charLen, minSize, maxSize);
          this.writeChars(buffer, chars);
        } else {
          buffer.writeBit(1);
          encodeUnconstrainedLength(buffer, charLen);
          this.writeChars(buffer, chars);
        }
      } else {
        if (charLen < minSize || charLen > maxSize) {
          throw new Error(`String length ${charLen} out of range [${minSize}, ${maxSize}]`);
        }
        encodeConstrainedLength(buffer, charLen, minSize, maxSize);
        this.writeChars(buffer, chars);
      }
      return;
    }

    // Unconstrained length
    encodeUnconstrainedLength(buffer, charLen);
    this.writeChars(buffer, chars);
  }

  private decodeKnownMultiplier(buffer: BitBuffer): string {
    const { fixedSize, minSize, maxSize, extensible } = this.config;

    if (fixedSize !== undefined) {
      if (extensible) {
        const extBit = buffer.readBit();
        if (extBit === 0) {
          return this.readChars(buffer, fixedSize);
        }
        const len = decodeUnconstrainedLength(buffer);
        return this.readChars(buffer, len);
      }
      return this.readChars(buffer, fixedSize);
    }

    if (minSize !== undefined && maxSize !== undefined) {
      if (extensible) {
        const extBit = buffer.readBit();
        if (extBit === 0) {
          const len = decodeConstrainedLength(buffer, minSize, maxSize);
          return this.readChars(buffer, len);
        }
        const len = decodeUnconstrainedLength(buffer);
        return this.readChars(buffer, len);
      }
      const len = decodeConstrainedLength(buffer, minSize, maxSize);
      return this.readChars(buffer, len);
    }

    const len = decodeUnconstrainedLength(buffer);
    return this.readChars(buffer, len);
  }

  private writeChars(buffer: BitBuffer, chars: string[]): void {
    for (const ch of chars) {
      if (this._bitsPerChar > 0) {
        buffer.writeBits(this.charToCode.get(ch)!, this._bitsPerChar);
      }
    }
  }

  private readChars(buffer: BitBuffer, count: number): string {
    let result = '';
    for (let i = 0; i < count; i++) {
      if (this._bitsPerChar === 0) {
        result += this.effectiveAlphabetArray[0];
        continue;
      }
      const code = buffer.readBits(this._bitsPerChar);
      const ch = this.codeToChar.get(code);
      if (ch === undefined) {
        throw new Error(`Character code ${code} not in permitted alphabet`);
      }
      result += ch;
    }
    return result;
  }

  /**
   * SIZE counts characters, so it says nothing about the number of octets and
   * PER ignores it for UTF8String (X.691 30.6). It is only checked here.
   */
  private encodeAsOctets(buffer: BitBuffer, value: string): void {
    const { fixedSize, minSize, maxSize, extensible } = this.config;
    const charLen = [...value].length;
    const min = fixedSize ?? minSize ?? 0;
    const max = fixedSize ?? maxSize ?? Infinity;
    if (!extensible && (charLen < min || charLen > max)) {
      throw new Error(
        fixedSize !== undefined
          ? `String length ${charLen} does not match fixed size ${fixedSize}`
          : `String length ${charLen} out of range [${min}, ${max}]`
      );
    }

    const bytes = new TextEncoder().encode(value);
    encodeUnconstrainedLength(buffer, bytes.length);
    buffer.writeOctets(bytes);
  }

  private decodeAsOctets(buffer: BitBuffer): string {
    const len = decodeUnconstrainedLength(buffer);
    return new TextDecoder().decode(buffer.readOctets(len));
  }

  decodeWithMetadata(buffer: BitBuffer): DecodedNode {
    return primitiveDecodeWithMetadata(this, buffer);
  }
}
