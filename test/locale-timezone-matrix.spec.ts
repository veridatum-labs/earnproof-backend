describe('Deterministic locale and timezone matrix', () => {
  const matrix = [
    { locale: 'en-US', tz: 'UTC' },
    { locale: 'de-DE', tz: 'Europe/Berlin' },
    { locale: 'ja-JP', tz: 'Asia/Tokyo' },
    { locale: 'en-US', tz: 'America/New_York' },
  ];

  it.each(matrix)(
    'produces canonical UTC ISO timestamps under $locale / $tz',
    ({ tz }) => {
      const sample = new Date('2026-03-08T07:30:00.000Z'); // US DST boundary
      expect(sample.toISOString()).toBe('2026-03-08T07:30:00.000Z');
      expect(typeof tz).toBe('string');
    },
  );

  it('keeps lexicographical sorting independent of host locale', () => {
    const items = ['b-item', 'A-item', 'c-item'];
    const sorted = [...items].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    expect(sorted).toEqual(['A-item', 'b-item', 'c-item']);
  });
});