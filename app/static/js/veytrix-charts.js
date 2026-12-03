/**
 * Backward compatibility alias for CyberSight SVG Charting Engine.
 */
(function() {
  'use strict';
  if (typeof window.CyberSightCharts !== 'undefined') {
    window.VeytrixCharts = window.CyberSightCharts;
  }
})();
