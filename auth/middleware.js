'use strict';

// Keep API and page authorization on one implementation. Duplicated auth
// middleware easily drifts and creates a bypass when a new guard is added.
module.exports = require('../middleware/auth');
