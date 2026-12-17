import { plainToInstance } from 'class-transformer';
import {
  IsInt,
  IsOptional,
  IsString,
  MaxLength,
  Min,
  validateSync,
} from 'class-validator';

class FuzzSampleDto {
  @IsString()
  @MaxLength(64)
  label!: string;

  @IsOptional()
  @IsInt()
  @Min(0)
  limit?: number;
}

function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

function generateFuzzValue(rng: () => number, depth = 0): unknown {
  if (depth >= 3) {
    return rng() > 0.5 ? 'leaf' : 0;
  }
  const choice = Math.floor(rng() * 7);
  switch (choice) {
    case 0:
      return '';
    case 1:
      return '🚀_unicode_テスト_\u0000_edge';
    case 2:
      return 'a'.repeat(Math.floor(rng() * 128));
    case 3:
      return Math.floor((rng() - 0.5) * 10000);
    case 4:
      return Number.NaN;
    case 5:
      return null;
    default:
      return { nested: generateFuzzValue(rng, depth + 1) };
  }
}

describe('public DTO validation property-based fuzzing', () => {
  it('validates seeded fuzz inputs deterministically without crashing', () => {
    const seed = 20261217;
    const rngA = createSeededRng(seed);
    const rngB = createSeededRng(seed);

    for (let i = 0; i < 100; i++) {
      const payloadA = {
        label: generateFuzzValue(rngA),
        limit: generateFuzzValue(rngA),
      };
      const payloadB = {
        label: generateFuzzValue(rngB),
        limit: generateFuzzValue(rngB),
      };

      const errorsA = validateSync(plainToInstance(FuzzSampleDto, payloadA));
      const errorsB = validateSync(plainToInstance(FuzzSampleDto, payloadB));

      expect(errorsA.map((e) => e.property)).toEqual(
        errorsB.map((e) => e.property),
      );
    }
  });
});
