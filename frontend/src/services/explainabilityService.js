import apiClient from './api';

export const explainabilityService = {
  /**
   * Fetch model explainability attribution for a scan ID or input
   * @param {string} scanId - Scan identifier
   */
  async getExplanation(scanId) {
    const encodedId = encodeURIComponent(scanId);
    const candidateEndpoints = [
      `/api/explainability/${encodedId}`,
      `/api/xai/attribution?id=${encodedId}`,
      `/api/explain?scan_id=${encodedId}`,
      `/explain`
    ];

    for (const endpoint of candidateEndpoints) {
      try {
        const response = await apiClient.get(endpoint);
        return normalizeXaiResponse(response.data);
      } catch (err) {
        if (err.status === 404) continue;
        throw err;
      }
    }

    throw new Error('Explainable AI (XAI) result was not found for this scan.');
  },

  /**
   * Explains a specific URL prediction using on-demand attribution
   */
  async explainUrlPrediction(url, modelName = 'auto') {
    const candidateEndpoints = [
      `/api/xai/url`,
      `/api/explainability/predict`,
      `/explain/url`
    ];

    for (const endpoint of candidateEndpoints) {
      try {
        const response = await apiClient.post(endpoint, { url, model: modelName });
        return normalizeXaiResponse(response.data);
      } catch (err) {
        if (err.status === 404) continue;
        throw err;
      }
    }

    throw new Error('On-demand URL Explainability service not available on current backend.');
  }
};

function normalizeXaiResponse(data) {
  if (!data) return null;

  return {
    modelType: data.model_type || data.model_name || 'Unavailable',
    attributionMethod: data.method || 'Unavailable',
    prediction: data.prediction || 'Unavailable',
    summary: data.summary || '',
    topFeatures: data.top_features ?? [],
    neuralGradients: data.neural_gradients ?? []
  };
}

export default explainabilityService;
