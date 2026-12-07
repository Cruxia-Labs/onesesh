"""Full joint-model checkpoints. Caller serializes saves/loads and updates.

Local integrity is not authenticity. Only load reviewed local artifacts. All
schema/identity checks precede mutation; an exceptional device/OOM failure during
restoration is not a transactional rollback guarantee. Existing directories are
never overwritten, including interrupted saves. No hard links are required.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import random

import torch

FORMAT = 'joint-full-checkpoint/1'


def _json(value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    if len(raw) > 1024*1024:
        raise ValueError('checkpoint metadata exceeds bound')
    return json.loads(raw)


def _natural(value, name):
    if type(value) is not int or value < 0:
        raise ValueError(name+' must be a nonnegative integer')


def _cursor(value, depth=0):
    if depth > 8:
        raise ValueError('cursor nesting exceeds bound')
    if type(value) is int:
        _natural(value, 'cursor')
    elif type(value) is dict and value and all(type(k) is str for k in value):
        for member in value.values(): _cursor(member, depth+1)
    elif type(value) is list and value:
        for member in value: _cursor(member, depth+1)
    else:
        raise ValueError('cursor must contain nonnegative integer positions')
    return _json(value)


def _sha(path):
    digest = hashlib.sha256()
    with open(path,'rb') as source:
        for chunk in iter(lambda:source.read(8*1024*1024),b''): digest.update(chunk)
    return digest.hexdigest()


def _tensor_hash(tensors):
    digest = hashlib.sha256()
    for name,value in sorted(tensors.items()):
        header=json.dumps([name,str(value.dtype),list(value.shape)],separators=(',',':')).encode()
        digest.update(len(header).to_bytes(8,'big'));digest.update(header)
        raw=value.detach().cpu().contiguous().reshape(-1).view(torch.uint8).numpy().tobytes()
        digest.update(len(raw).to_bytes(8,'big'));digest.update(raw)
    return digest.hexdigest()


def _model(backbone,memory):
    named={}; kinds={}; modes={}
    for prefix,module in [('backbone',backbone),('memory',memory)]:
        if not isinstance(module,torch.nn.Module): raise TypeError('torch module required')
        for name,child in module.named_modules(): modes[prefix+'.'+name]=child
        for kind,items in [('parameter',module.named_parameters(remove_duplicate=False)),
                           ('buffer',module.named_buffers(remove_duplicate=False))]:
            for name,tensor in items:
                key=prefix+'.'+name
                if key in named: raise ValueError('ambiguous tensor name')
                if tensor.layout!=torch.strided or tensor.device.type=='meta':
                    raise ValueError('only materialized dense strided tensors supported')
                named[key]=tensor;kinds[key]=kind
    aliases={}; unique={}; structure={}; storage=[]
    for name,tensor in sorted(named.items()):
        canonical=aliases.setdefault(id(tensor),name)
        if canonical!=name:
            if kinds[name]!=kinds[canonical]: raise ValueError('parameter/buffer alias is ambiguous')
            continue
        if tensor.numel():
            s=tensor.untyped_storage(); start=s.data_ptr(); end=start+s.nbytes()
            for device,other_start,other_end in storage:
                if tensor.device==device and start<other_end and other_start<end:
                    raise ValueError('distinct tensors share storage; explicit tied Parameter objects required')
            storage.append((tensor.device,start,end))
        unique[name]=tensor
        structure[name]=dict(shape=list(tensor.shape),dtype=str(tensor.dtype),kind=kinds[name],
                             requires_grad=bool(tensor.requires_grad))
    return unique,dict(tensors=structure,aliases={name:aliases[id(t)] for name,t in sorted(named.items())}),modes


def _ownership(optimizer,tensors):
    if type(optimizer) is not torch.optim.AdamW: raise TypeError('exact torch.optim.AdamW required')
    if (optimizer._optimizer_load_state_dict_pre_hooks or optimizer._optimizer_load_state_dict_post_hooks):
        raise ValueError('optimizer restore hooks are not supported')
    by_id={id(p):name for name,p in tensors.items() if isinstance(p,torch.nn.Parameter) and p.requires_grad}
    seen=set();groups=[]
    for group in optimizer.param_groups:
        names=[]
        for parameter in group['params']:
            identity=id(parameter)
            if identity not in by_id or identity in seen: raise ValueError('optimizer ownership missing, frozen, foreign or duplicate')
            seen.add(identity);names.append(by_id[identity])
        groups.append(dict(parameters=names,options=_json({k:v for k,v in group.items() if k!='params'})))
    if seen!=set(by_id): raise ValueError('optimizer must own every trainable parameter')
    return groups


def _cpu(value):
    if isinstance(value,torch.Tensor): return value.detach().cpu().clone()
    if isinstance(value,dict): return {k:_cpu(v) for k,v in value.items()}
    if isinstance(value,list): return [_cpu(v) for v in value]
    if isinstance(value,tuple): return tuple(_cpu(v) for v in value)
    return value


def _validate_optimizer(saved,ownership,tensors):
    if type(saved) is not dict or set(saved)!={'state','param_groups'}: raise ValueError('invalid optimizer payload')
    groups=saved['param_groups']
    if type(groups) is not list or len(groups)!=len(ownership) or type(saved['state']) is not dict:
        raise ValueError('optimizer groups differ')
    ids={}
    for group,binding in zip(groups,ownership):
        if _json({k:v for k,v in group.items() if k!='params'})!=binding['options']:
            raise ValueError('optimizer options differ')
        if len(group['params'])!=len(binding['parameters']): raise ValueError('optimizer group width differs')
        for index,name in zip(group['params'],binding['parameters']):
            if type(index) is not int or index<0 or index in ids: raise ValueError('invalid optimizer parameter ID')
            ids[index]=(name,bool(group.get('amsgrad',False)))
    if any(type(index) is not int for index in saved['state']) or not set(saved['state']).issubset(ids):
        raise ValueError('foreign optimizer state')
    for index,state in saved['state'].items():
        name,amsgrad=ids[index]; parameter=tensors[name]
        keys={'step','exp_avg','exp_avg_sq'}|({'max_exp_avg_sq'} if amsgrad else set())
        if type(state) is not dict or set(state)!=keys: raise ValueError('incomplete AdamW state')
        step=state['step']
        if not isinstance(step,torch.Tensor) or step.ndim!=0 or step.dtype not in (torch.float32,torch.float64) or not torch.isfinite(step).all() or float(step)<0 or float(step)!=int(float(step)):
            raise ValueError('invalid optimizer step')
        for key in keys-{'step'}:
            value=state[key]
            if (not isinstance(value,torch.Tensor) or value.shape!=parameter.shape or value.dtype!=parameter.dtype
                    or value.layout!=torch.strided or not torch.isfinite(value).all()):
                raise ValueError('optimizer moment shape, dtype or value differs')


def _rng():
    return dict(cpu=torch.get_rng_state().clone(),cuda=[s.cpu().clone() for s in torch.cuda.get_rng_state_all()] if torch.cuda.is_available() else [],
                python=random.getstate())


def _validate_rng(rng):
    if type(rng) is not dict or set(rng)!={'cpu','cuda','python'}: raise ValueError('invalid RNG payload')
    torch.Generator(device='cpu').set_state(rng['cpu'])
    random.Random().setstate(rng['python'])
    count=torch.cuda.device_count() if torch.cuda.is_available() else 0
    if type(rng['cuda']) is not list or len(rng['cuda'])!=count: raise ValueError('CUDA RNG device count differs')
    for index,state in enumerate(rng['cuda']): torch.Generator(device=f'cuda:{index}').set_state(state)


def save_checkpoint(path, *, backbone,memory,optimizer,bindings,config,step,cursor,generation):
    path=Path(path)
    if path.exists() or path.is_symlink(): raise FileExistsError('checkpoint directory already exists, possibly incomplete')
    _natural(step,'step');_natural(generation,'generation');cursor=_cursor(cursor)
    if type(bindings) is not dict or type(config) is not dict: raise ValueError('bindings and config must be JSON objects')
    tensors,structure,modules=_model(backbone,memory)
    ownership=_ownership(optimizer,tensors)
    payload=dict(tensors={name:_cpu(t) for name,t in tensors.items()},optimizer=_cpu(optimizer.state_dict()),rng=_rng())
    _validate_optimizer(payload['optimizer'],ownership,tensors);_validate_rng(payload['rng'])
    if any(not torch.isfinite(t).all() for t in payload['tensors'].values()): raise ValueError('nonfinite model tensor')
    metadata=dict(format=FORMAT,bindings=_json(bindings),config=_json(config),step=step,cursor=cursor,generation=generation,
        structure=structure,ownership=ownership,modes={name:module.training for name,module in modules.items()},
        tensor_sha256=_tensor_hash(payload['tensors']),payload_file='payload.pt',torch_version=str(torch.__version__))
    _json(metadata)
    if path.exists() or path.is_symlink(): raise FileExistsError('checkpoint directory already exists, possibly incomplete')
    path.mkdir(parents=True,exist_ok=False)
    pending=path/'payload.pt.pending'
    with pending.open('xb') as stream:
        torch.save(payload,stream);stream.flush();os.fsync(stream.fileno())
    os.replace(pending,path/'payload.pt')
    metadata.update(payload_sha256=_sha(path/'payload.pt'),payload_bytes=(path/'payload.pt').stat().st_size)
    raw=json.dumps(metadata,sort_keys=True,indent=2,allow_nan=False).encode()
    with (path/'manifest.json.pending').open('xb') as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    os.replace(path/'manifest.json.pending',path/'manifest.json')
    return metadata


def load_checkpoint(path, *, backbone,memory,optimizer,expected_bindings,expected_config):
    path=Path(path)
    manifest_path=path/'manifest.json'
    if path.is_symlink() or manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError('incomplete or symlinked checkpoint; explicit recovery required')
    if manifest_path.stat().st_size>1024*1024: raise ValueError('manifest exceeds bound')
    metadata=json.loads(manifest_path.read_bytes())
    fields={'format','bindings','config','step','cursor','generation','structure','ownership','modes','tensor_sha256',
            'payload_file','torch_version','payload_sha256','payload_bytes'}
    if set(metadata)!=fields or metadata['format']!=FORMAT: raise ValueError('unsupported checkpoint format')
    _natural(metadata['step'],'step');_natural(metadata['generation'],'generation');_cursor(metadata['cursor'])
    if metadata['bindings']!=_json(expected_bindings) or metadata['config']!=_json(expected_config):
        raise ValueError('checkpoint bindings or configuration differ')
    tensors,structure,modules=_model(backbone,memory)
    ownership=_ownership(optimizer,tensors)
    if structure!=metadata['structure'] or ownership!=metadata['ownership']:
        raise ValueError('model structure, aliasing, trainability or optimizer ownership differs')
    if set(metadata['modes'])!=set(modules) or any(type(v) is not bool for v in metadata['modes'].values()):
        raise ValueError('module mode identities differ')
    if metadata['payload_file']!='payload.pt': raise ValueError('unsafe payload name')
    payload_path=path/'payload.pt'
    if payload_path.is_symlink() or not payload_path.is_file() or payload_path.stat().st_size!=metadata['payload_bytes'] or _sha(payload_path)!=metadata['payload_sha256']:
        raise ValueError('payload integrity failure')
    payload=torch.load(payload_path,map_location='cpu',weights_only=True)
    if type(payload) is not dict or set(payload)!={'tensors','optimizer','rng'} or set(payload['tensors'])!=set(tensors):
        raise ValueError('invalid checkpoint payload')
    for name,current in tensors.items():
        value=payload['tensors'][name]
        if (not isinstance(value,torch.Tensor) or value.shape!=current.shape or value.dtype!=current.dtype
                or value.layout!=torch.strided or not torch.isfinite(value).all()):
            raise ValueError('model tensor shape, dtype or value differs')
    if _tensor_hash(payload['tensors'])!=metadata['tensor_sha256']: raise ValueError('model tensor identity differs')
    _validate_optimizer(payload['optimizer'],ownership,tensors)
    _validate_rng(payload['rng'])
    # Only now mutate destination objects. Named tensors include nonpersistent
    # buffers and restore each tied object once, without module load hooks.
    with torch.no_grad():
        for name,current in tensors.items():
            current.copy_(payload['tensors'][name])
            if isinstance(current,torch.nn.Parameter): current.grad=None
    optimizer.load_state_dict(payload['optimizer'])
    for name,module in modules.items(): module.training=metadata['modes'][name]
    torch.set_rng_state(payload['rng']['cpu'])
    if payload['rng']['cuda']: torch.cuda.set_rng_state_all(payload['rng']['cuda'])
    random.setstate(payload['rng']['python'])
    return metadata
