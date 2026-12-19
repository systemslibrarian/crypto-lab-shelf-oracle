import { expect, it, vi } from 'vitest';
import { Lab } from './state';

it('keeps the committed seed, sampler and key together on entropy failure', async () => {
  const lab = await Lab.create();
  await lab.setSeed('classroom-example');
  const before = lab.snapshot();
  const sampler = lab.random;
  const version = lab.parameterVersion;
  const changes = vi.fn();
  lab.subscribe(changes);

  const entropy = vi.spyOn(crypto, 'getRandomValues').mockImplementationOnce(() => {
    throw new Error('Classroom entropy unavailable');
  });
  try {
    await expect(lab.setSeed(null)).rejects.toThrow('Classroom entropy unavailable');
    expect(lab.snapshot().seed).toBe(before.seed);
    expect(lab.snapshot().sk).toBe(before.sk);
    expect(lab.random).toBe(sampler);
    expect(lab.parameterVersion).toBe(version);
    expect(changes).not.toHaveBeenCalled();
  } finally {
    entropy.mockRestore();
  }

  await lab.setSeed(null);
  expect(lab.snapshot().seed).toBeNull();
  expect(lab.snapshot().sk).not.toBe(before.sk);
  expect(lab.random).not.toBe(sampler);
  expect(changes).toHaveBeenCalledOnce();
});
