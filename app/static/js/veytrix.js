/**
 * Backward compatibility alias for CyberSight core utilities.
 */
(function() {
  'use strict';
  // If CyberSight is not loaded yet, forward to window.CyberSight when ready
  if (typeof window.CyberSight === 'undefined') {
    // Already defined in cybersight.js
  }
})();
