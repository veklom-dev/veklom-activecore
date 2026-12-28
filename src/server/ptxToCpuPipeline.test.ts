import assert from 'node:assert/strict';
import test from 'node:test';
import {
  SAMPLE_SAXPY_PTX,
  analyzeAndScalarizeUniforms,
  buildCpuHeapMappings,
  compileAndRunPtxOnCpu,
  parsePtxKernel,
  probePtxToolchains,
} from './ptxToCpuPipeline.ts';

test('PTX-to-CPU pipeline parses SAXPY kernel and scalarizes block-uniform instructions', () => {
  const parsed = parsePtxKernel(SAMPLE_SAXPY_PTX);
  assert.equal(parsed.kernelName, 'saxpy_kernel');
  assert.equal(parsed.version, '7.8');
  assert.equal(parsed.target, 'sm_80');
  assert.equal(parsed.params.length, 5);

  const scalar = analyzeAndScalarizeUniforms(parsed);
  assert.ok(scalar.uniformInstructions >= 8, `Expected >=8 uniform instructions, got ${scalar.uniformInstructions}`);
  assert.ok(scalar.divergentInstructions >= 5, `Expected >=5 divergent instructions, got ${scalar.divergentInstructions}`);
  assert.ok(scalar.scalarizationRatioPct > 40);

  const mappings = buildCpuHeapMappings(parsed, 8);
  assert.equal(mappings.length, 3);
  assert.ok(mappings.every((m) => m.hostAlignmentBytes === 64 && m.cudaSpace === 'global'));
});

test('PTX-to-CPU compiles scalarized x86-64 native binary via GCC and executes exact SAXPY math', () => {
  const tc = probePtxToolchains();
  assert.ok(tc.gccPath, 'Expected local GCC (w64devkit) to be detected');

  const res = compileAndRunPtxOnCpu({
    ptxSource: SAMPLE_SAXPY_PTX,
    x: [1, 2, 3, 4, 5, 6, 7, 8],
    y: [10, 20, 30, 40, 50, 60, 70, 80],
    alpha: 2.5,
  });

  assert.equal(res.ok, true, res.error);
  assert.deepEqual(res.outputValues, [12.5, 25, 37.5, 50, 62.5, 75, 87.5, 100]);
  assert.ok(res.scalarization.hoistedInstructions >= 8);
  assert.ok(res.generatedC.includes('veklom_aligned_alloc(64'));
  console.log(
    `PTX_X86_PASS kernel=${res.kernelName} backend=${res.backend} hoisted=${res.scalarization.hoistedInstructions}/${res.scalarization.totalInstructions} (${res.scalarization.scalarizationRatioPct}%) compileMs=${res.compileMs} execMs=${res.execMs} out=${JSON.stringify(res.outputValues)}`
  );
});
