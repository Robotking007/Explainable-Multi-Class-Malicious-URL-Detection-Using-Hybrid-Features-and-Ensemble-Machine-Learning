import { Activity, ArrowRight } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Busy, Dialog, EmptyPanel, ErrorNotice, displayTime } from '../workspace/WorkspaceUI';
import { useResource } from '../../services/workspace';

export default function NotificationsDrawer({ onClose }) {
  const { data, loading, error } = useResource('/api/workspace/activity');
  return <Dialog title="Recent activity" onClose={onClose}>
    <ErrorNotice error={error} />
    {loading ? <Busy text="Loading activity" /> : data?.items.length ?
      <div className="workspace-timeline">{data.items.slice(0, 6).map(event => <article key={event.id}>
        <span><Activity size={15} /></span><div><h3>{event.action.replaceAll('_', ' ')}</h3><p>{displayTime(event.timestamp)}</p></div>
        <span className="workspace-label">{event.status.replaceAll('_', ' ')}</span>
      </article>)}</div> : !error && <EmptyPanel icon={Activity} title="No activity yet" text="Account and investigation events will appear here." />}
    <Link className="workspace-inline-link" to="/activity" onClick={onClose}>Open activity timeline <ArrowRight size={15} /></Link>
  </Dialog>;
}
