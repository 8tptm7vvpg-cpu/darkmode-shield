import html, json, urllib.request, xml.etree.ElementTree as ET, datetime as dt, re, email.utils, pathlib
from urllib.parse import urlparse
now=dt.datetime.now(dt.timezone.utc); reports=[]; errors=[]
def fetch(url):
    with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'DarkmodeShield public advisory reader'}),timeout=25) as r:
        b=r.read(8_000_001)
        if len(b)>8_000_000: raise ValueError('feed too large')
        return b
regions={'United States':(-98,39),'United Kingdom':(-2,54),'Germany':(10,51),'France':(2,46),'Australia':(134,-25),'Canada':(-106,56),'Japan':(138,36),'India':(79,22),'Ukraine':(31,49),'Brazil':(-52,-14)}
def location(title):
    for name,(lon,lat) in regions.items():
        if re.search(r'\b(?:targets?|targeting|affects?|affecting|hits?|hitting|victims in|attacks on)\s+(?:the\s+)?'+re.escape(name)+r'\b',title,re.I): return dict(region=name,lon=lon,lat=lat)
    return {}
try:
    data=json.loads(fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'))
    for x in sorted(data['vulnerabilities'],key=lambda x:x['dateAdded'],reverse=True)[:15]:
        reports.append(dict(title=x['cveID']+' · '+x['vulnerabilityName'],summary='CISA lists this vulnerability as known exploited. '+x['shortDescription'][:500],source='CISA KEV',date=x['dateAdded'],url='https://www.cisa.gov/known-exploited-vulnerabilities-catalog'))
except Exception: errors.append('CISA feed unavailable')
try:
    root=ET.fromstring(fetch('https://www.bleepingcomputer.com/feed/'))
    for x in root.findall('./channel/item')[:25]:
        title=x.findtext('title','')[:250]; url=x.findtext('link',''); date=email.utils.parsedate_to_datetime(x.findtext('pubDate',''))
        if date.tzinfo is None: date=date.replace(tzinfo=dt.timezone.utc)
        if now-date>dt.timedelta(days=14) or urlparse(url).hostname!='www.bleepingcomputer.com' or urlparse(url).scheme!='https': continue
        reports.append(dict(title=title,summary=html.unescape(re.sub(r'<[^>]*>', ' ', x.findtext('description','')))[:700] or 'Published cybersecurity news headline. Read the original article for details and verification.',source='BleepingComputer (news reporting)',date=date.isoformat(),url=url,**location(title)))
except Exception: errors.append('News feed unavailable')
if not reports: raise SystemExit('No source reports retrieved; retaining previous snapshot')
pathlib.Path('DARMODE-SHIELD-RADAR.json').write_text(json.dumps(dict(updated=now.isoformat(),reports=reports,errors=errors),ensure_ascii=False,indent=2))
