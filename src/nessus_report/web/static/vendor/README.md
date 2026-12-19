Vendored three.js r187 (0.187.0, MIT, see LICENSE). r187 ships unminified builds only.
three.module.js and three.core.js are byte-identical to upstream build/.
OrbitControls.js is examples/jsm/controls/OrbitControls.js with one change:
`from 'three'` -> `from './three.module.js'`.
