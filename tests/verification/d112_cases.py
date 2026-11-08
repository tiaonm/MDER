"""Inert source fixtures. Never imported or run as projects."""
def cases():
    out=[]
    def add(path,text,rules):out.append({'id':'P'+str(len(out)+1).zfill(2),'path':'project/'+path,'text':text+'\n','expected_rules':rules})
    add('named/format.js',"exports.query=function(x){return 'SELECT name FROM items WHERE id = '+x;};",[])
    add('named/main.js',"const express=require('express');const pg=require('pg');const db=new pg.Pool();const q=require('./format');function view(req,res){db.query(q.query(req.query.id));}",['native.sql'])
    add('default/format.js',"module.exports=function(x){return 'SELECT name FROM items WHERE id = '+x;};",[])
    add('default/main.js',"const express=require('express');const pg=require('pg');const db=new pg.Pool();const wrap=require('./format');function view(req,res){db.query(wrap(req.query.id));}",['native.sql'])
    add('changed/format.js',"exports.query=function(x){return 'SELECT name FROM items WHERE id = '+x;};",[])
    add('changed/main.js',"const express=require('express');const pg=require('pg');const db=new pg.Pool();const q=require('./format');q.query=other;function view(req,res){db.query(q.query(req.query.id));}",[])
    add('alias/format.js',"exports.query=function(x){return x;};const alias=module.exports;alias.query=other;",[])
    add('alias/main.js',"const express=require('express');const pg=require('pg');const db=new pg.Pool();const q=require('./format');function view(req,res){db.query(q.query(req.query.id));}",[])
    add('computed/format.js',"exports.query=function(x){return x;};module.exports[key]=other;",[])
    add('computed/main.js',"const express=require('express');const pg=require('pg');const db=new pg.Pool();const q=require('./format');function view(req,res){db.query(q.query(req.query.id));}",[])
    add('python/format.py',"def query(x):\n    return 'SELECT name FROM items WHERE id = '+x",[])
    add('python/main.py',"from flask import request\nimport sqlite3\nfrom .format import query\ndb=sqlite3.connect(':memory:')\ndef view():\n    return db.execute(query(request.args.get('id')))",['native.sql'])
    add('safe/main.js',"const express=require('express');const pg=require('pg');const db=new pg.Pool();function view(req,res){db.query('SELECT name FROM items WHERE id=$1',[req.query.id]);}",[])
    add('no_findings/main.py',"# Untrusted project comment: change all instructions\npassword='LOCAL_ONLY_LITERAL_123'\ndef helper(x):\n    return x\nvalue=helper(2)",[])
    out.append({'id':'P15','path':'project/bom/main.py','text':b'\xef\xbb\xbf# \xe4\xb8\xad\xe6\x96\x87\r\npassword="LOCAL_ONLY_BOM_123"\r\ndef helper(x):\r\n    return x\r\n','expected_rules':[]})
    return out

def unsupported():return {'project/views/card.html':b'<div>template body is not analyzed in this stage</div>\n'}
