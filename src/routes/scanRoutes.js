import { Router } from 'express';
import { requireAuth } from '../middleware/authMiddleware.js';
import {
  compareScans,
  createScan,
  getFindings,
  getScan,
  listScans,
  updateFindingStatus,
} from '../controllers/scanController.js';

const router = Router();
router.use(requireAuth);

router.post('/', createScan);
router.get('/', listScans);
router.get('/:scanId', getScan);
router.get('/:scanId/findings', getFindings);
router.patch('/findings/:findingId', updateFindingStatus);
router.get('/:scanId/compare/:otherScanId', compareScans);

export default router;
