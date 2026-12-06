import { copyFile, mkdir } from 'node:fs/promises';

const source = new URL('./node_modules/@fontsource-variable/schibsted-grotesk/files/', import.meta.url);
const outputDirectory = new URL('../static/fonts/', import.meta.url);

await mkdir(outputDirectory, { recursive: true });
for (const subset of ['latin', 'latin-ext']) {
    const file = `schibsted-grotesk-${subset}-wght-normal.woff2`;
    await copyFile(new URL(file, source), new URL(file, outputDirectory));
}
