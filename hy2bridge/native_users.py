"""Verify and reconcile live VLESS accounts without restarting their core."""
import time
from uuid import UUID


def supports_inbound(node, tag):
    tags=getattr(node, '_user_tags', None)
    return not (getattr(node, '_user_reconcile', False) is True and isinstance(tags, (list, tuple))) or tag in tags


def account(value):
    if not isinstance(value,dict) or set(value)-{'id','email','level','flow','encryption'}:
        raise ValueError('Unsupported VLESS account fields')
    email=value.get('email')
    level=value.get('level',0)
    flow=value.get('flow','')
    if not isinstance(email,str) or not email or type(level)!=int or not 0<=level<=4294967295:
        raise ValueError('A VLESS account requires a unique email and valid level')
    if flow not in ('','xtls-rprx-vision') or value.get('encryption','') not in ('','none'):
        raise ValueError('Unsupported VLESS account settings')
    return {'email':email,'id':str(UUID(str(value['id']))),'level':level,'flow':flow}


def targets(node, tag, user=None):
    """Map one allowed policy to the concrete inbound(s) of this native node."""
    spec=getattr(node,'_transport_profiles',None)
    if spec is None:
        if supports_inbound(node,tag):
            yield tag,user
        return
    if tag!=spec.source:
        return
    from .transport_profiles import MASQUE_TAG, masque_credentials
    for actual in spec.tags:
        if not supports_inbound(node,actual):
            continue
        mapped=user
        if user is not None:
            from xray_api.types.account import MasqueAccount, VLESSAccount
            if actual==MASQUE_TAG:
                mapped=MasqueAccount(email=user.email,level=user.level,
                    password=masque_credentials(spec.job,user.email,user.id))
            else:
                mapped=VLESSAccount(email=user.email,level=user.level,id=user.id)
        yield actual,mapped


def accounts(values, protocol='vless'):
    result={}
    for value in values:
        if protocol=='masque':
            email=value['email']
            level=value.get('level',0)
            if (not isinstance(email,str) or not email or ':' in email or type(level)!=int
                    or not isinstance(value.get('pass'),str) or not value['pass']
                    or set(value)-{'email','level','pass'}):
                raise ValueError('Invalid MASQUE account')
            item={'email':email,'level':level,'pass':value['pass']}
        else:
            item=account(value)
        if item['email'] in result:raise ValueError('Duplicate VLESS account email')
        result[item['email']]=item
    return result


def reconcile(api,config,tags,make_account):
    """Return false only for unsupported schemas/API. Uncertainty raises.

    The caller must hold the same endpoint lock as user add/remove operations
    across this call and the following verified REST acknowledgement.
    """
    if not tags or len(tags)!=len(set(tags)):return False
    inbounds={item.get('tag'):item for item in config.get('inbounds',[])}
    try:
        desired={tag:accounts(inbounds[tag]['settings'].get('clients',[]),inbounds[tag]['protocol'])
                 for tag in tags if inbounds[tag].get('protocol') in ('vless','masque')}
        if set(desired)!=set(tags):return False
    except (ValueError,KeyError,TypeError):
        return False
    deadline=time.monotonic()+15
    def timeout():
        remaining=deadline-time.monotonic()
        if remaining<=0:raise ConnectionError('VLESS user synchronization deadline exceeded')
        return min(2,remaining)
    try:
        actual={tag:accounts(api.get_inbound_users(tag,timeout=timeout()),inbounds[tag]['protocol']) for tag in tags}
    except (NotImplementedError,ValueError):
        return False
    for tag in tags:
        for email,old in actual[tag].items():
            if desired[tag].get(email)!=old:
                limit=timeout()
                try:api.remove_inbound_user(tag,email,timeout=limit)
                except Exception:pass
        for email,wanted in desired[tag].items():
            if actual[tag].get(email)!=wanted:
                limit=timeout()
                if inbounds[tag]['protocol']=='masque':
                    from xray_api.types.account import MasqueAccount
                    value=MasqueAccount(email=email,level=wanted['level'],password=wanted['pass'])
                else:
                    value=make_account(**wanted)
                try:api.add_inbound_user(tag,value,timeout=limit)
                except Exception:pass
    try:
        confirmed={tag:accounts(api.get_inbound_users(tag,timeout=timeout()),inbounds[tag]['protocol']) for tag in tags}
    except Exception:
        raise ConnectionError('Live VLESS users could not be verified') from None
    if confirmed!=desired:
        raise ConnectionError('Live VLESS users differ from the controller policy') from None
    # A timed-out mutation may have committed. The final live query is decisive.
    return True
