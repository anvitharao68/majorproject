
import { useState, useEffect, useCallback } from 'react'
import './App.css'

const API = 'http://127.0.0.1:8000'

function getRisk(score) {
  if (score >= 75) return 'High'
  if (score >= 40) return 'Medium'
  return 'Low'
}

function getEventType(event) {
  if (event.explanation) return event.explanation
  if (event.failed_logins >= 5) return 'Elevated failed-login activity'
  if (event.api_requests >= 250) return 'Elevated API request volume'
  if (event.network_mb >= 30) return 'Unusual network transfer'
  if (event.cpu_percent >= 75) return 'High CPU usage'
  if (event.memory_percent >= 75) return 'High memory usage'
  return event.is_anomaly ? 'Unusual telemetry pattern' : 'Normal telemetry'
}

function formatTime(timestamp) {
  if (!timestamp) return '—'
  const date = new Date(timestamp)
  return Number.isNaN(date.getTime()) ? timestamp : date.toLocaleString()
}

function App() {
  const [activeTab, setActiveTab] = useState('Overview')
  const [events, setEvents] = useState([])
  const [alerts, setAlerts] = useState([])
  const [status, setStatus] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [updatingId, setUpdatingId] = useState(null)
  const [selectedEvent, setSelectedEvent] = useState(null)
  const [searchTerm, setSearchTerm] = useState('')
  const [riskFilter, setRiskFilter] = useState('All')
  const [lastUpdated, setLastUpdated] = useState(null)
  const [refreshing, setRefreshing] = useState(false)
  const [awsStatus, setAwsStatus] = useState(null)
  const [awsMetrics, setAwsMetrics] = useState([])
  const [awsLoading, setAwsLoading] = useState(false)
  const [awsError, setAwsError] = useState('')
  const [awsEc2Data, setAwsEc2Data] = useState(null)
  const [awsEc2Error, setAwsEc2Error] = useState('')
  const [notifications, setNotifications] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem('cloudsentinel_notifications') || '[]')
    } catch {
      return []
    }
  })

  const [dismissedAlertIds, setDismissedAlertIds] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem('cloudsentinel_dismissed') || '[]')
    } catch {
      return []
    }
  })

  const [seenAlertIds, setSeenAlertIds] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem('cloudsentinel_seen_alerts') || '[]')
    } catch {
      return []
    }
  })
  const navigation = ['Overview', 'Telemetry', 'Anomalies', 'Alerts']

  const loadData = useCallback(async () => {
    setRefreshing(true)
    try {
      const [eventsResponse, alertsResponse, statusResponse] =
        await Promise.all([
          fetch(`${API}/api/events?limit=100`),
          fetch(`${API}/api/alerts`),
          fetch(`${API}/api/status`),
        ])

      if (!eventsResponse.ok || !alertsResponse.ok || !statusResponse.ok) {
        throw new Error('Backend request failed')
      }

      const eventsData = await eventsResponse.json()
      const alertsData = await alertsResponse.json()
      const statusData = await statusResponse.json()

      setEvents(eventsData.events || [])
      setAlerts(alertsData.alerts || [])
      setStatus(statusData)
      setLastUpdated(new Date())
      setError('')
    } catch {
      setError('Cannot connect to backend. Make sure FastAPI is running on port 8000.')
    } finally {
      setLoading(false)
      setRefreshing(false)
    }
  }, [])

  const loadAwsData = useCallback(async () => {
    setAwsLoading(true)
    setAwsError('')

    try {
      const statusResponse = await fetch(`${API}/api/aws/status`)
      const statusData = await statusResponse.json()

      if (!statusResponse.ok) {
        throw new Error(statusData.detail || 'AWS connection failed.')
      }

      setAwsStatus(statusData)

      const metricsResponse = await fetch(`${API}/api/aws/metrics`)
      const metricsData = await metricsResponse.json()

      if (!metricsResponse.ok) {
        throw new Error(metricsData.detail || 'Could not load CloudWatch metrics.')
      }

      setAwsMetrics(Array.isArray(metricsData.metrics) ? metricsData.metrics : [])
    } catch (err) {
      setAwsError(err instanceof Error ? err.message : 'Could not connect to AWS.')
    }

    try {
      const ec2Response = await fetch(`${API}/api/aws/ec2-telemetry`)
      const ec2Data = await ec2Response.json()

      if (!ec2Response.ok) {
        throw new Error(ec2Data.detail || 'Could not load EC2 telemetry.')
      }

      setAwsEc2Data(ec2Data)
      setAwsEc2Error('')
    } catch (err) {
      setAwsEc2Error(err instanceof Error ? err.message : 'Could not load EC2 telemetry.')
    } finally {
      setAwsLoading(false)
    }
  }, [])

  useEffect(() => {
    loadData()
    const interval = setInterval(loadData, 10000)
    return () => clearInterval(interval)
  }, [loadData])

  useEffect(() => {
    loadAwsData()
    const interval = setInterval(loadAwsData, 30000)
    return () => clearInterval(interval)
  }, [loadAwsData])

  useEffect(() => {
    if (!alerts.length) return

    const currentIds = alerts
      .filter(alert => alert.status === 'New')
      .map(alert => String(alert.alert_id))

    const newIds = currentIds.filter(id => !seenAlertIds.includes(id))

    if (seenAlertIds.length > 0 && newIds.length > 0) {
      const newNotifications = alerts
        .filter(alert =>
          newIds.includes(String(alert.alert_id)) &&
          !dismissedAlertIds.includes(String(alert.alert_id))
        )
        .map(alert => ({
          id: String(alert.alert_id),
          message: `New alert: ${alert.explanation || `Alert #${alert.alert_id}`}`,
          time: new Date().toLocaleTimeString()
        }))

      if (newNotifications.length > 0) {
        setNotifications(current => [
          ...newNotifications.filter(notification =>
            !current.some(item => item.id === notification.id)
          ),
          ...current
        ].slice(0, 5))
      }
    }

    if (newIds.length > 0) {
      setSeenAlertIds(current => [...new Set([...current, ...newIds])])
    }
  }, [alerts, seenAlertIds, dismissedAlertIds])

  useEffect(() => {
    try {
      localStorage.setItem(
        'cloudsentinel_notifications',
        JSON.stringify(notifications)
      )
      localStorage.setItem(
        'cloudsentinel_dismissed',
        JSON.stringify(dismissedAlertIds)
      )
      localStorage.setItem(
        'cloudsentinel_seen_alerts',
        JSON.stringify(seenAlertIds)
      )
    } catch {
      setError('Could not save notification preferences in this browser.')
    }
  }, [notifications, dismissedAlertIds, seenAlertIds])

  const updateAlertStatus = async (alert, newStatus) => {
    const alertId = alert.alert_id

    if (alertId === undefined || alertId === null) {
      setError('This alert has no alert_id. Cannot update its status.')
      return
    }

    setUpdatingId(String(alertId))
    setError('')

    try {
      const response = await fetch(
        `${API}/api/alerts/${encodeURIComponent(alertId)}`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ status: newStatus }),
        }
      )

      const result = await response.json()

      if (!response.ok) {
        throw new Error(result.detail || 'Could not update alert.')
      }

      setAlerts(current =>
        current.map(item =>
          String(item.alert_id) === String(alertId)
            ? { ...item, ...result.alert, status: newStatus }
            : item
        )
      )
    } catch (err) {
      setError(err.message || 'Failed to update alert status.')
    } finally {
      setUpdatingId(null)
    }
  }

  const latestEvent = events[0] || {}
  const newAlerts = alerts.filter(alert => alert.status === 'New').length

  const metrics = [
    {
      label: 'CPU Usage',
      value: latestEvent.cpu_percent != null ? `${Number(latestEvent.cpu_percent).toFixed(1)}%` : '—',
      change: 'Latest stored event',
      icon: '◉',
    },
    {
      label: 'Memory Usage',
      value: latestEvent.memory_percent != null ? `${Number(latestEvent.memory_percent).toFixed(1)}%` : '—',
      change: 'Latest stored event',
      icon: '▤',
    },
    {
      label: 'Suspicious Events',
      value: String(events.filter(event => event.is_anomaly === true || event.is_anomaly === 1).length).padStart(2, '0'),
      change: 'In loaded event history',
      icon: '◎',
    },
    {
      label: 'New Alerts',
      value: String(newAlerts).padStart(2, '0'),
      change: 'Awaiting action',
      icon: '⚠',
    },
    {
      label: 'Network Traffic',
      value: latestEvent.network_mb != null ? `${Number(latestEvent.network_mb).toFixed(2)} MB` : '—',
      change: 'Latest stored event',
      icon: '⇄',
    },
  ]

  const anomalies = events.filter(
    event => event.is_anomaly === true || event.is_anomaly === 1
  )

  const visibleEvents = activeTab === 'Alerts'
    ? alerts.map(alert => ({
        ...alert,
        id: alert.alert_id,
        type: alert.explanation || 'Security alert',
        risk: getRisk(Number(alert.risk_score || 0)),
        time: formatTime(alert.timestamp),
      }))
    : (activeTab === 'Anomalies' ? anomalies : events).map(event => ({
        ...event,
        id: event.event_id ?? event.id,
        type: getEventType(event),
        risk: event.is_anomaly
          ? getRisk(Number(event.risk_score || 0))
          : 'Low',
        time: formatTime(event.timestamp),
      }))

  const filteredEvents = visibleEvents.filter(event => {
    const search = searchTerm.trim().toLowerCase()
    const matchesSearch = !search || [event.id, event.service, event.type, event.status, event.explanation]
      .some(value => String(value ?? '').toLowerCase().includes(search))
    const matchesRisk = riskFilter === 'All' || event.risk === riskFilter
    return matchesSearch && matchesRisk
  })

  const getFactors = event => {
    if (!event) return []
    const factors = [
      ['CPU usage', event.cpu_percent, '%', 75],
      ['Memory usage', event.memory_percent, '%', 75],
      ['Network transfer', event.network_mb, ' MB', 30],
      ['API requests', event.api_requests, '', 250],
      ['Failed logins', event.failed_logins, '', 5],
    ]
    return factors.filter(([, value]) => value !== undefined && value !== null)
      .map(([label, value, unit, threshold]) => ({ label, value, unit, threshold, elevated: Number(value) >= threshold }))
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">C</div>
          <div>
            <h2>CloudSentinel</h2>
            <span>Cloud Security Intelligence</span>
          </div>
        </div>

        <div className="nav-label">MONITORING</div>
        <nav>
          {navigation.map(item => (
            <button
              key={item}
              className={`nav-item ${activeTab === item ? 'active' : ''}`}
              onClick={() => setActiveTab(item)}
            >
              <span>{({ Overview: '◫', Telemetry: '⌁', Anomalies: '◎', Alerts: '♧' })[item]}</span>
              {item}
              {item === 'Alerts' && <small>{newAlerts}</small>}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="connection-dot" />
          <div>
            <strong>{error ? 'Connection issue' : 'Local dashboard'}</strong>
            <span>{error ? 'Check backend' : 'FastAPI connected'}</span>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <div className="breadcrumb">CloudSentinel / {activeTab}</div>
            <h1>{activeTab === 'Overview' ? 'Security Overview' : activeTab}</h1>
          </div>
          <div className="topbar-right">
            <div className="topbar-status-group"><span className={`environment ${error ? 'environment-offline' : ''}`}><span /> {error ? 'OFFLINE' : 'BACKEND CONNECTED'}</span><small className="last-updated">Updated {lastUpdated ? lastUpdated.toLocaleTimeString() : '—'}</small></div>
            <div className="avatar">CS</div>
          </div>
        </header>

        <section className="notification-panel">
          <div className="notification-heading">
            <div>
              <h3>Alert Notifications</h3>
              <p>New security alerts detected by CloudSentinel</p>
            </div>
            <span className="notification-count">
              {notifications.length}
            </span>
          </div>

          {notifications.length === 0 ? (
            <p className="empty-notifications">
              No new notifications.
            </p>
          ) : (
            <div className="notification-list">
              {notifications.map(notification => (
                <div className="notification-item" key={notification.id}>
                  <span className="notification-dot" />
                  <div className="notification-message">
                    <strong>{notification.message}</strong>
                    <small>{notification.time}</small>
                  </div>
                  <button
                    className="notification-dismiss"
                    onClick={() => {
                      setDismissedAlertIds(current => [
                        ...current,
                        notification.id
                      ])
                      setNotifications(current =>
                        current.filter(item => item.id !== notification.id)
                      )
                    }}
                  >
                    Dismiss
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="welcome-row">
          <div>
            <h2>Cloud infrastructure at a glance</h2>
            <p>Monitor telemetry, identify anomalies, and manage security alerts.</p>
          </div>
          <button className="refresh-button" onClick={loadData} disabled={refreshing}>{refreshing ? 'Refreshing…' : '↻ Refresh data'}</button>
        </section>

        {error && <p className="demo-note">{error}</p>}
        {loading && <p className="demo-note">Loading CloudSentinel data...</p>}

        <div className="source-banner"><span className="source-indicator" /><div><strong>Local telemetry history</strong><span>Dashboard cards and charts use stored CloudSentinel events. AWS metrics are shown separately below.</span></div></div>

        <section className="metric-grid">
          {metrics.map((metric, index) => (
            <article className="metric-card" key={metric.label}>
              <div className="metric-heading">
                <span>{metric.label}</span>
                <span className={`metric-icon metric-icon-${index}`}>{metric.icon}</span>
              </div>
              <div className="metric-value">{metric.value}</div>
              <div className="metric-footer">
                <span className="status-dot" />
                {metric.change}
              </div>
            </article>
          ))}
        </section>

        <section className="panel aws-panel">
          <div className="panel-header">
            <div>
              <h3>AWS Cloud Integration</h3>
              <p>Read-only AWS connection · live AWS data is kept separate from local demo telemetry</p>
            </div>
            <button
              className="refresh-button"
              onClick={loadAwsData}
              disabled={awsLoading}
            >
              {awsLoading ? 'Refreshing...' : 'Refresh AWS'}
            </button>
          </div>

          <div className="aws-summary">
            <div>
              <span>Connection</span>
              <strong className={awsStatus?.status === 'connected' ? 'aws-connected' : 'aws-disconnected'}>
                {awsStatus?.status === 'connected' ? 'Connected' : awsLoading ? 'Checking…' : 'Not connected'}
              </strong>
            </div>
            <div>
              <span>Region</span>
              <strong>{awsStatus?.region || '—'}</strong>
            </div>
            <div>
              <span>CloudWatch metrics</span>
              <strong>{awsMetrics.length}</strong>
            </div>
          </div>

          {awsError && <p className="demo-note">{awsError}</p>}

          {!awsError && awsStatus?.status === 'connected' && (
            <div className="aws-metrics-list">
              <h4>Available CloudWatch metrics</h4>
              {awsMetrics.length === 0 ? (
                <p className="demo-note">
                  No CloudWatch metrics found in this region yet. This is not a connection failure.
                </p>
              ) : (
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Namespace</th>
                        <th>Metric</th>
                        <th>Dimensions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {awsMetrics.map((metric, index) => (
                        <tr key={`${metric.namespace}-${metric.metric_name}-${index}`}>
                          <td>{metric.namespace || '—'}</td>
                          <td>{metric.metric_name || '—'}</td>
                          <td>
                            {metric.dimensions?.length
                              ? metric.dimensions.map(item => `${item.Name}=${item.Value}`).join(', ')
                              : 'None'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          <div className="aws-metrics-list">
            <h4>EC2 Instance Telemetry</h4>
            {awsEc2Error ? (
              <p className="demo-note">{awsEc2Error}</p>
            ) : awsEc2Data === null ? (
              <p className="demo-note">Loading EC2 instance telemetry...</p>
            ) : (
              <>
                <div className="aws-summary">
                  <div>
                    <span>Running instances</span>
                    <strong>{awsEc2Data.count ?? awsEc2Data.instances?.length ?? 0}</strong>
                  </div>
                  <div>
                    <span>Region</span>
                    <strong>{awsEc2Data.region || awsStatus?.region || '—'}</strong>
                  </div>
                </div>
                {awsEc2Data.instances?.length ? (
                  <div className="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>Instance</th>
                          <th>State</th>
                          <th>Type</th>
                          <th>Availability Zone</th>
                          <th>CPU Utilization</th>
                          <th>Last Updated</th>
                        </tr>
                      </thead>
                      <tbody>
                        {awsEc2Data.instances.map((instance, index) => (
                          <tr key={instance.instance_id || index}>
                            <td>
                              <strong>{instance.name || 'Unnamed instance'}</strong>
                              <div className="muted-cell">{instance.instance_id || '—'}</div>
                            </td>
                            <td>{instance.state || '—'}</td>
                            <td>{instance.instance_type || '—'}</td>
                            <td>{instance.availability_zone || '—'}</td>
                            <td>{instance.cpu_utilization == null
                              ? 'No data'
                              : `${Number(instance.cpu_utilization).toFixed(1)}%`}</td>
                            <td className="muted-cell">{formatTime(instance.timestamp)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="demo-note">
                    {awsEc2Data.message || 'No running EC2 instances found in this region. The endpoint is working, but live EC2 CPU telemetry is unavailable until an instance is running.'}
                  </p>
                )}
              </>
            )}
          </div>
        </section>

        {activeTab === 'Overview' || activeTab === 'Telemetry' ? (
          <section className="content-grid">
            <article className="panel chart-panel">
              <div className="panel-header">
                <div>
                  <h3>Recent telemetry</h3>
                  <p>Recent local telemetry · CPU and memory</p>
                </div>
              </div>
              <div className="chart-legend">
                <span><i className="legend-cpu" /> CPU</span>
                <span><i className="legend-memory" /> Memory</span>
              </div>
              <div className="chart-area">
                <div className="chart-grid">
                  {[100, 75, 50, 25, 0].map(value => (
                    <div className="grid-line" key={value}><span>{value}%</span></div>
                  ))}
                </div>
                <svg className="chart-svg" viewBox="0 0 700 220" preserveAspectRatio="none">
                  {(() => {
                    const points = [...events].reverse().slice(-13)
                    if (!points.length) return null

                    const line = key => points.map((event, index) => {
                      const x = points.length > 1 ? index * 700 / (points.length - 1) : 350
                      const value = Math.max(0, Math.min(100, Number(event[key]) || 0))
                      return `${x},${220 - value * 2.2}`
                    }).join(' ')

                    return (
                      <>
                        <polyline points={line('cpu_percent')} fill="none" stroke="#6694ff" strokeWidth="3" />
                        <polyline points={line('memory_percent')} fill="none" stroke="#33c7ad" strokeWidth="2.5" />
                      </>
                    )
                  })()}
                </svg>
              </div>
              <div className="chart-labels"><span>Older events</span><span>Latest event</span></div>
              <p className="demo-note source-note">Source: CloudSentinel event history (SQLite). This chart is not live AWS CloudWatch telemetry.</p>
            </article>

            <article className="panel anomaly-panel">
              <div className="panel-header">
                <div><h3>Anomaly detection</h3><p>Backend detector status</p></div>
                <span className="model-badge">Isolation Forest</span>
              </div>
              <div className="detector-status">
                <div className="detector-graphic">◎</div>
                <h2>{status?.model || 'Model status unavailable'}</h2>
                <p>{status?.status === 'ok' ? 'Backend API is responding.' : 'Waiting for backend status.'}</p>
              </div>
              <div className="detector-details">
                <div><span>Detection engine</span><strong>{status?.model || '—'}</strong></div>
                <div><span>Telemetry source</span><strong>SQLite history</strong></div>
                <div><span>Automated remediation</span><strong>Disabled</strong></div>
              </div>
            </article>
          </section>
        ) : null}

        {activeTab === 'Overview' || activeTab === 'Anomalies' || activeTab === 'Alerts' ? (
          <section className="panel events-panel">
            <div className="panel-header">
              <div>
                <h3>{activeTab === 'Anomalies' ? 'Detected anomalies' : activeTab === 'Alerts' ? 'Alert management' : 'Recent security events'}</h3>
                <p>{activeTab === 'Alerts' ? 'Update and persist alert status' : 'Data from CloudSentinel backend'}</p>
              </div>
              <span className="event-count">{filteredEvents.length} of {visibleEvents.length} records</span>
            </div>

            <div className="event-filters">
              <input aria-label="Search events" value={searchTerm} onChange={event => setSearchTerm(event.target.value)} placeholder="Search ID, service, or detection…" />
              <select aria-label="Filter by risk" value={riskFilter} onChange={event => setRiskFilter(event.target.value)}>
                <option value="All">All risk levels</option>
                <option value="High">High risk</option>
                <option value="Medium">Medium risk</option>
                <option value="Low">Low risk</option>
              </select>
            </div>

            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Event ID</th>
                    <th>Service</th>
                    <th>Detection</th>
                    <th>Risk</th>
                    <th>Time</th>
                    <th>Status / Action</th>
                    <th>Investigate</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredEvents.length ? filteredEvents.slice(0, 100).map(event => (
                    <tr key={event.id}>
                      <td className="event-id">{event.id ?? '—'}</td>
                      <td>{event.service || '—'}</td>
                      <td title={event.type}>{event.type}</td>
                      <td><span className={`risk-badge risk-${String(event.risk).toLowerCase()}`}>{event.risk}</span></td>
                      <td className="muted-cell">{event.time}</td>
                      <td>
                        {activeTab !== 'Alerts' ? (
                          event.status || (event.is_anomaly ? 'Anomaly' : 'Recorded')
                        ) : (
                          <div className="alert-actions">
                            <span>{event.status || 'New'}</span>
                            {event.status !== 'Acknowledged' && event.status !== 'Resolved' && (
                              <button
                                className="resolve-button"
                                disabled={updatingId === String(event.alert_id)}
                                onClick={() => updateAlertStatus(event, 'Acknowledged')}
                              >
                                Acknowledge
                              </button>
                            )}
                            {event.status !== 'Resolved' && (
                              <button
                                className="resolve-button"
                                disabled={updatingId === String(event.alert_id)}
                                onClick={() => updateAlertStatus(event, 'Resolved')}
                              >
                                Resolve
                              </button>
                            )}
                            {event.status === 'Resolved' && (
                              <button
                                className="resolve-button"
                                disabled={updatingId === String(event.alert_id)}
                                onClick={() => updateAlertStatus(event, 'New')}
                              >
                                Reopen
                              </button>
                            )}
                          </div>
                        )}
                      </td>
                      <td><button className="inspect-button" onClick={() => setSelectedEvent(event)}>Inspect</button></td>
                    </tr>
                  )) : (
                    <tr><td colSpan="7" className="empty-state">{loading ? 'Loading...' : searchTerm || riskFilter !== 'All' ? 'No events match these filters.' : 'No records available.'}</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            {selectedEvent && (
              <section className="investigation-panel">
                <div className="investigation-header">
                  <div>
                    <span className="eyebrow">EVENT INVESTIGATION</span>
                    <h3>Event #{selectedEvent.id ?? selectedEvent.event_id ?? '—'}</h3>
                    <p>{selectedEvent.type || selectedEvent.explanation || 'Security event'}</p>
                  </div>
                  <button className="close-detail-button" onClick={() => setSelectedEvent(null)} aria-label="Close investigation">×</button>
                </div>
                <div className="investigation-summary">
                  <div><span>Risk level</span><strong className={`risk-text risk-text-${String(selectedEvent.risk || 'Low').toLowerCase()}`}>{selectedEvent.risk || 'Low'}</strong></div>
                  <div><span>Service</span><strong>{selectedEvent.service || '—'}</strong></div>
                  <div><span>Timestamp</span><strong>{selectedEvent.time || formatTime(selectedEvent.timestamp)}</strong></div>
                  <div><span>Detection status</span><strong>{selectedEvent.status || (selectedEvent.is_anomaly ? 'Anomaly' : 'Recorded')}</strong></div>
                </div>
                <h4>Telemetry signals</h4>
                <div className="factor-grid">
                  {getFactors(selectedEvent).map(factor => (
                    <div className={`factor-item ${factor.elevated ? 'factor-elevated' : ''}`} key={factor.label}>
                      <span>{factor.label}</span>
                      <strong>{factor.value}{factor.unit}</strong>
                      <small>{factor.elevated ? 'Above example rule threshold' : 'Below example rule threshold'}</small>
                    </div>
                  ))}
                </div>
                <p className="demo-note">Threshold comparisons are explainability hints based on the current example rules; an elevated value alone does not prove malicious activity. The model can flag unusual combinations of signals.</p>
              </section>
            )}
            <p className="demo-note">Status changes are saved to SQLite through the FastAPI backend. Local events and AWS metrics are displayed as separate data sources.</p>
          </section>
        ) : null}

        <footer className="footer">
          <span>CloudSentinel · Cloud Security Monitoring</span>
          <span>FastAPI · SQLite · Isolation Forest</span>
        </footer>
      </main>
    </div>
  )
}

export default App
