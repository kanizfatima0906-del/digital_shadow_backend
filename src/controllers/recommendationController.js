import { Recommendation } from '../models/index.js';

export async function listRecommendations(req, res, next) {
  try {
    const recommendations = await Recommendation.findAll({
      where: { userId: req.user.id },
      order: [['createdAt', 'DESC']],
    });
    res.json({ recommendations });
  } catch (error) { next(error); }
}

export async function updateRecommendation(req, res, next) {
  try {
    if (!['open', 'completed', 'dismissed'].includes(req.body.status)) {
      return res.status(400).json({ message: 'Invalid recommendation status' });
    }
    const recommendation = await Recommendation.findOne({
      where: { id: req.params.id, userId: req.user.id },
    });
    if (!recommendation) return res.status(404).json({ message: 'Recommendation not found' });
    recommendation.status = req.body.status;
    await recommendation.save();
    res.json({ recommendation });
  } catch (error) { next(error); }
}
