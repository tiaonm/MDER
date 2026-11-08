"""Eight extra boundaries from actual assign_expr integration failure.

Original 48 are unchanged. These bytes are never executed/imported.
"""


def cases():
    rows = []
    def add(name, code, expected):
        rows.append({'id':'D111-B'+str(len(rows)+1).zfill(2),'path':'d111/boundary_'+name+'.js',
                     'text':"const express=require('express');\n"+code+'\n','expected_rules':expected})
    mg="let mg=require('mongoose');let Users=mg.model('User');"
    add('reassigned_model',mg+"Users=other;function view(req,res){Users.find(req.body);}",[])
    add('reassigned_module',"let mg=require('mongoose');mg=other;const Users=mg.model('User');function view(req,res){Users.find(req.body);}",[])
    add('deleted_member',mg+"delete Users.find;function view(req,res){Users.find(req.body);}",[])
    add('mixed_dao_callers',"const m=require('mongodb');function DAO(db){const col=db.collection('x');this.lookup=function(x){col.find({$where:x});};}new DAO(other);m.MongoClient.connect('fixed',function(err,db){const dao=new DAO(db);function view(req,res){dao.lookup(req.query.value);}});",[])
    add('duplicate_method',"const m=require('mongodb');function DAO(db){const col=db.collection('x');this.lookup=function(x){col.find({$where:x});};this.lookup=function(x){};}m.MongoClient.connect('fixed',function(err,db){const dao=new DAO(db);function view(req,res){dao.lookup(req.query.value);}});",[])
    add('conditional_method',"const m=require('mongodb');function DAO(db){const col=db.collection('x');if(false){this.lookup=function(x){col.find({$where:x});};}}m.MongoClient.connect('fixed',function(err,db){const dao=new DAO(db);function view(req,res){dao.lookup(req.query.value);}});",[])
    add('updated_options',"const s=require('swig');const options={autoescape:true};options.autoescape=false;s.setDefaults(options);",['native.templateescape'])
    add('template_member_replaced',"const n=require('nunjucks');const alias=n;alias.renderString=function(x){};function view(req,res){n.renderString(req.body.template);}",[])
    add('configure_optional_path_off',"const n=require('nunjucks');n.configure({autoescape:false});",['native.templateescape'])
    add('configure_optional_path_on',"const n=require('nunjucks');n.configure({autoescape:true});",[])
    add('configure_path_only',"const n=require('nunjucks');n.configure('views');",[])
    add('captured_framework_object',"const s=require('swig');const app=express();function setup(){app.locals.flag=true;s.setDefaults({autoescape:false});}",['native.templateescape'])
    add('local_framework_tdz',"const s=require('swig');function setup(){app.locals.flag=true;const app=express();s.setDefaults({autoescape:false});}",[])
    add('captured_framework_replaced',"const s=require('swig');let app=express();app=undefined;function setup(){app.locals.flag=true;s.setDefaults({autoescape:false});}",[])
    add('node_dirname',"const s=require('swig');const app=express();function setup(){app.use(__dirname);s.setDefaults({autoescape:false});}",['native.templateescape'])
    add('node_dirname_tdz',"const s=require('swig');function setup(){console.log(__dirname);const __dirname='fixed';s.setDefaults({autoescape:false});}",[])
    add('numeric_constraint_through_summary',"const m=require('mongoose');const U=m.model('User');function filter(x){return {$where:`field > ${x}`};}function view(req,res){U.find(filter(Number(req.query.value)));}",[])
    add('string_not_numeric_through_summary',"const m=require('mongoose');const U=m.model('User');function filter(x){return {$where:`field > ${x}`};}function view(req,res){U.find(filter(String(req.query.value)));}",['native.nosql'])
    add('line_comment_off',"const s=require('swig');s.setDefaults({\n// option explanation\nautoescape:false});",['native.templateescape'])
    add('block_comment_off',"const s=require('swig');s.setDefaults({autoescape:false /* autoescape:true */});",['native.templateescape'])
    add('comment_only_off_not_actual',"const s=require('swig');s.setDefaults({/* autoescape:false */autoescape:true});",[])
    add('comment_string_not_property',"const s=require('swig');s.setDefaults({note:'autoescape:false',autoescape:true});",[])
    add('spread_still_unknown',"const s=require('swig');s.setDefaults({autoescape:false,/* not proof */...other});",[])
    add('accessor_still_unknown',"const s=require('swig');s.setDefaults({/* getter */get autoescape(){return false;}});",[])
    add('commented_arguments_and_parameters',"const s=require('swig');function setup(/* no actual parameter */){s.setDefaults(/* option */{autoescape:(/* value */false)});}",['native.templateescape'])
    add('nosql_comment_identity',"const m=require('mongoose');const U=m.model('User');function view(/* request role */req,res){U.find(/* filter */{userName:req.body.userName /* data, not spread */});}",['native.nosql'])
    return rows


def crossfile_cases():
    """Three unmodified source roles demonstrate CommonJS, not file-name rules."""
    return [
        {'id':'D111-C01','path':'d111/cjs/dao.js','text':"function DAO(db){const col=db.collection('items');this.lookup=function(value){col.find({$where:`field > ${value}`});};}module.exports.DAO=DAO;\n",'expected_rules':['native.nosql']},
        {'id':'D111-C02','path':'d111/cjs/handler.js','text':"const DAO=require('./dao').DAO;module.exports=function(db){const dao=new DAO(db);this.view=function(req,res){dao.lookup(req.query.value);};};\n",'expected_rules':[]},
        {'id':'D111-C03','path':'d111/cjs/main.js','text':"const express=require('express');const mongo=require('mongodb');const Handler=require('./handler');mongo.MongoClient.connect('fixed',function(err,db){const handler=new Handler(db);});\n",'expected_rules':[]},
    ]
