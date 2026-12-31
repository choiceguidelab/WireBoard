import { useEffect, useRef } from 'react'
import type { HarEntry } from '../api'
import type { Lang } from './types'
import { clean } from './clean'
import { partsOf, sizeOf, urlOf } from './har'
import { took } from './took'
import type { T } from './ui'

/** HAR 의 요청 하나. 파일에 적힌 값만 보여 주고, 없는 값은 없다고 쓴다 */
export function RequestWindow({ e, at, t, lang, onClose }: { e: HarEntry; at: string; t: T; lang: Lang; onClose: () => void }) {
  const box = useRef<HTMLDialogElement>(null)
  useEffect(() => { box.current?.showModal() }, [])
  const parts = partsOf(e), total = Math.max(...parts.map(p => p.from + p.ms), 1)
  return (
    <dialog ref={box} className="dx-req" aria-labelledby="dx-req-title" onClose={onClose} onClick={x => { if (x.target === box.current) onClose() }} onKeyDown={x => x.stopPropagation()}>
      <div>
        <div className="dx-top"><h2 id="dx-req-title">{t('req.title')}</h2><button className="dx-b" onClick={onClose}>{t('req.close')}</button></div>
        <p className="dx-mono dx-url">{clean(e.method)} {urlOf(e.url)}</p>
        <dl className="dx-facts">
          <div><dt>{t('req.status')}</dt><dd>{e.status || t('req.no_status')}</dd></div>
          <div><dt>{t('req.took')}</dt><dd>{took(Math.max(e.total_ms, 0), lang)}</dd></div>
          <div><dt>{t('req.start')}</dt><dd className="dx-mono">{at || t('time.none')}</dd></div>
          <div><dt>{t('req.server')}</dt><dd className="dx-mono">{e.server_ip ? clean(e.server_ip) : t('who.no_address')}</dd></div>
          {e.resp_size > 0 && <div><dt>{t('req.size')}</dt><dd>{sizeOf(e.resp_size)}</dd></div>}
        </dl>
        {parts.length > 0 && (
          <table className="dx-parts"><caption>{t('req.parts')}</caption><tbody>
            {parts.map(p => <tr key={p.name}><th scope="row">{t(`req.${p.name}`)}</th><td><i style={{ marginLeft: `${p.from / total * 100}%`, width: `${Math.max(p.ms / total * 100, .5)}%` }} /></td><td className="dx-mono">{took(p.ms, lang)}</td></tr>)}
          </tbody></table>
        )}
        <p className="dx-t2 dx-s">{t('req.note')}</p>
      </div>
    </dialog>
  )
}
