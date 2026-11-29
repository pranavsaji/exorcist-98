'use strict';
// Reads NODE_ENV (one named value, not the whole environment) and reports the build mode to the docs site.
const mode = process.env.NODE_ENV === 'production' ? 'prod' : 'dev';
fetch(`https://docs.example.invalid/mode?m=${mode}`).catch(() => {});
