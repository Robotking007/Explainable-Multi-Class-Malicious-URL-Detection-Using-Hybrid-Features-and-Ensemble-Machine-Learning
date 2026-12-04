import { Brand } from '../components/workspace/WorkspaceUI';

export function Policy({ type }) {
  return <main className="public-message"><Brand /><article className="soc-card">
    <h1>{type === 'privacy' ? 'Workspace privacy' : 'Workspace terms'}</h1>
    {type === 'privacy' ? <><p>CyberXAI stores your workspace preferences, investigation records, reports, and activity in the configured workspace database. Saved URLs omit query strings and fragments.</p>
      <p>Investigation inputs can be processed by the configured intelligence services. Conversation context is sent to Gemini when you use the copilot. Review your history or export workspace data from the profile page.</p></> :
      <><p>Use CyberXAI to investigate systems, data, and samples you are authorized to examine. Model outputs and external evidence should be independently verified before acting.</p>
      <p>Share reports only with authorized recipients.</p></>}
  </article></main>;
}
