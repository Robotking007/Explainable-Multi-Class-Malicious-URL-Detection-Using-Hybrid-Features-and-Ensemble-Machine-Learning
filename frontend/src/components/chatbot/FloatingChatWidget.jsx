import React, { useState, useRef, useEffect } from 'react';
import {
  X,
  Send,
  Bot,
  User,
  Trash2,
  Sparkles,
  AlertCircle,
  Minimize2,
  Maximize2
} from 'lucide-react';
import chatbotService from '../../services/chatbotService';
import { useBackend } from '../../context/BackendContext';
import { useScans } from '../../context/ScanContext';
import useReducedMotion from '../../utils/motion';
import useRequestScope from '../../utils/requestScope';

export const FloatingChatWidget = () => {
  const { activeScan } = useScans();
  return <ChatWidget key={activeScan?.id || 'general'} scanId={activeScan?.id} />;
};

function ChatWidget({ scanId }) {
  const [isOpen, setIsOpen] = useState(false);
  const [isExpanded, setIsExpanded] = useState(false);
  const [messages, setMessages] = useState([
    {
      id: 'welcome',
      role: 'assistant',
      content:
        'Ask the CyberXAI Copilot to interpret a saved investigation or explain a model result. Responses are AI-generated.',
      timestamp: ''
    }
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const { isOnline } = useBackend();
  const requestSignal = useRequestScope();
  const reducedMotion = useReducedMotion();
  const messagesEndRef = useRef(null);

  useEffect(() => {
    if (isOpen) messagesEndRef.current?.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth' });
  }, [messages, isOpen, reducedMotion]);

  const handleSend = async (textToSend) => {
    const text = textToSend || input;
    if (!text || !text.trim() || loading) return;

    setError(null);
    const userMsg = {
      id: `u-${Date.now()}`,
      role: 'user',
      content: text.trim(),
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    };

    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setLoading(true);

    const signal = requestSignal();
    try {
      const history = messages.filter(message => message.id !== 'welcome' && message.id !== 'welcome-reset');
      const res = await chatbotService.sendMessage(text.trim(), history, scanId, signal);
      if (signal.aborted) return;

      const botMsg = {
        id: `b-${Date.now()}`,
        role: 'assistant',
        content: res.content,
        model: res.model,
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      };
      setMessages((prev) => [...prev, botMsg]);
    } catch (err) {
      if (signal.aborted) return;
      setMessages(previous => previous.filter(message => message.id !== userMsg.id));
      setInput(current => current || userMsg.content);
      setError(err.message || 'Failed to query assistant from FastAPI server.');
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  };

  const clearChat = () => {
    setMessages([
      {
        id: 'welcome-reset',
        role: 'assistant',
        content: 'Conversation cleared. How can I assist with your threat intelligence analysis?',
        timestamp: ''
      }
    ]);
    setError(null);
  };

  const suggestedQuestions = chatbotService.getSuggestedQuestions();

  return (
    <div className="chat-dock">
      {/* Floating Toggle Button */}
        <button
          onClick={() => setIsOpen(open => !open)}
          className="soc-btn-secondary chat-dock-toggle"
          aria-label={isOpen ? 'Close AI Security Assistant' : 'Open AI Security Assistant'}
          aria-expanded={isOpen}
        >
          <Bot size={17} />
          <span className="hidden sm:inline">Copilot</span>
        </button>

      {/* Floating Chat Panel */}
      {isOpen && (
        <div
          className={`chat-dock-panel soc-card flex flex-col shadow-2xl overflow-hidden
            ${isExpanded ? 'w-[calc(100vw-24px)] sm:w-[600px] h-[80dvh]' : 'w-[calc(100vw-24px)] sm:w-[420px] h-[520px]'}
          `}
        >
          {/* Header */}
          <div className="flex items-center justify-between px-4 py-3 bg-[#080d19] border-b border-slate-800">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                <Bot className="w-4 h-4" />
              </div>
              <div>
                <h4 className="text-xs font-bold text-slate-100 font-mono flex items-center gap-1.5">
                  <span>AI Security Assistant</span>
                  <span className={`w-1.5 h-1.5 rounded-full ${isOnline ? 'bg-emerald-400' : 'bg-rose-500'}`} />
                </h4>
                <p className="text-[10px] text-cyan-400/90 font-mono flex items-center gap-1">
                  <Sparkles className="w-2.5 h-2.5" />
                  <span>Gemini</span>
                </p>
              </div>
            </div>

            <div className="flex items-center gap-1">
              <button
                onClick={clearChat}
                className="p-1.5 text-slate-400 hover:text-rose-400 transition-colors"
                title="Clear Chat"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={() => setIsExpanded(!isExpanded)}
                className="p-1.5 text-slate-400 hover:text-cyan-400 transition-colors hidden sm:block"
                title={isExpanded ? 'Restore' : 'Expand'}
              >
                {isExpanded ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
              </button>
              <button
                onClick={() => setIsOpen(false)}
                className="p-1.5 text-slate-400 hover:text-slate-100 transition-colors"
                title="Close"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Messages list */}
          <div className="flex-1 p-4 overflow-y-auto space-y-3 font-sans text-xs">
            {messages.map((m) => (
              <div
                key={m.id}
                className={`flex gap-2.5 ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                {m.role === 'assistant' && (
                  <div className="w-6 h-6 rounded-md bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 flex items-center justify-center flex-shrink-0 mt-0.5">
                    <Bot className="w-3.5 h-3.5" />
                  </div>
                )}

                <div
                  className={`max-w-[80%] rounded-xl px-3.5 py-2.5 leading-relaxed ${
                    m.role === 'user'
                      ? 'bg-cyan-600 text-slate-950 font-medium rounded-tr-none'
                      : 'bg-slate-900 border border-slate-800 text-slate-200 rounded-tl-none'
                  }`}
                >
                  <p className="whitespace-pre-wrap">{m.content}</p>
                  <span
                    className={`block text-[9px] mt-1 font-mono text-right ${
                      m.role === 'user' ? 'text-cyan-950/70' : 'text-slate-400'
                    }`}
                  >
                    {[m.timestamp, m.model].filter(Boolean).join(' · ')}
                  </span>
                </div>

                {m.role === 'user' && (
                  <div className="w-6 h-6 rounded-md bg-slate-800 text-slate-300 flex items-center justify-center flex-shrink-0 mt-0.5">
                    <User className="w-3.5 h-3.5" />
                  </div>
                )}
              </div>
            ))}

            {loading && (
              <div className="flex items-center gap-2 text-slate-400 text-xs italic py-2">
                <Bot className="w-4 h-4 text-cyan-400" />
                <span>Waiting for the assistant…</span>
              </div>
            )}

            {error && (
              <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs flex items-start gap-2">
                <AlertCircle className="w-4 h-4 text-rose-400 flex-shrink-0 mt-0.5" />
                <div>
                  <span className="font-semibold block font-mono text-[11px]">Copilot could not reply</span>
                  <span className="text-[11px] leading-tight">{error}</span>
                </div>
              </div>
            )}

            <div ref={messagesEndRef} />
          </div>

          {/* Suggested Prompts */}
          <div className="px-3 py-2 bg-[#090e1c] border-t border-slate-800/80 overflow-x-auto flex gap-1.5 scrollbar-none">
            {suggestedQuestions.map((q, idx) => (
              <button
                key={idx}
                onClick={() => handleSend(q)}
                disabled={loading}
                className="whitespace-nowrap px-2.5 py-1 rounded-full bg-slate-800/70 hover:bg-slate-700/80 text-[10px] text-cyan-300 border border-cyan-500/20 transition-all flex items-center gap-1 disabled:opacity-50"
              >
                <Sparkles className="w-2.5 h-2.5" />
                <span>{q}</span>
              </button>
            ))}
          </div>

          {/* Input box */}
          <form onSubmit={(e) => { e.preventDefault(); handleSend(); }} className="p-3 bg-[#080d19] border-t border-slate-800 flex gap-2">
            <input
              type="text"
              aria-label="Investigation question"
              maxLength={3000}
              placeholder="Ask about GNN analysis, XAI, or threats..."
              value={input}
              onChange={(e) => setInput(e.target.value)}
              disabled={loading}
              className="flex-1 bg-slate-900 border border-slate-700/80 rounded-lg px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-400 font-sans"
            />
            <button
              type="submit"
              aria-label="Send question"
              disabled={loading || !input.trim()}
              className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs flex items-center justify-center transition-all disabled:opacity-40"
            >
              <Send className="w-3.5 h-3.5" />
            </button>
          </form>
        </div>
      )}
    </div>
  );
};

export default FloatingChatWidget;
