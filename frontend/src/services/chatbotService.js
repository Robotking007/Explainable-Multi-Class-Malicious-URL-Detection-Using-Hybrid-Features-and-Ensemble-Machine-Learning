import apiClient from './api';

export const chatbotService = {
  async sendMessage(message, history = [], scanId = null, signal) {
    if (!message.trim()) throw new Error('Enter a question.');
    const { data } = await apiClient.post('/api/chat', {
      message: message.trim(), scan_id: scanId,
      history: history.slice(-10).map(({ role, content }) => ({ role, content })),
    }, { signal, timeout: 35000 });
    if (typeof data?.reply !== 'string' || !data.reply.trim()) throw new Error('The assistant did not return a response.');
    return { content: data.reply, model: data.model, provider: data.provider };
  },

  /**
   * Suggested standard questions for SOC analysts
   */
  getSuggestedQuestions() {
    return [
      "Why was this URL classified as malicious?",
      "What does this malware classification mean?",
      "Explain the top contributing features.",
      "What is ASN information?",
      "How does URL infrastructure graph analysis work?"
    ];
  }
};

export default chatbotService;
