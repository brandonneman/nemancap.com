'use strict';

const { handleNode } = require('../lib/handle');

// Vercel invokes this file. The build copies it into the function bundle,
// where site files live beside the code and are not published as static assets.
module.exports = (req, res) => handleNode(req, res);
