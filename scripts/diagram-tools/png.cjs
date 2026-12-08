// Deterministic raster copy of the canonical SVG; no system fonts or remote assets.
const fs = require('node:fs');
const path = require('node:path');
const { Resvg } = require('@resvg/resvg-js');
const [input, output, fonts] = process.argv.slice(2);
if (!input || !output || !fonts) throw new Error('Expected input.svg output.png font-directory');
let svg = fs.readFileSync(input, 'utf8');
// resvg does not load SVG @font-face WOFF subsets. Map D2's generated family
// aliases to the same full release TTF family, preserving weight and italic.
svg = svg.replace(/font-family:d2-\d+-font-(regular|bold|italic|semibold)/g, (_, weight) =>
  `font-family:Source Sans Pro;font-weight:${weight === 'bold' ? 700 : weight === 'semibold' ? 600 : 400};font-style:${weight === 'italic' ? 'italic' : 'normal'}`);
const renderer = new Resvg(svg, {
  font: {
    loadSystemFonts: false,
    fontFiles: ['Regular', 'Bold', 'Italic', 'Semibold'].map(w => path.join(fonts, `SourceSansPro-${w}.ttf`)),
    defaultFontFamily: 'Source Sans Pro',
  },
  background: '#ffffff',
});
fs.writeFileSync(output, renderer.render().asPng());
