"""Pure hand-IR and exact control-site faults, never a substitute native parser."""
import sys
from .support_semantic_bridge import bootstrap, hand_program, pure_run
from security_engine.semantics.limits import Budget, BudgetStop
from security_engine.semantics.summaries_e2b_v1 import Engine


class SiteStopBudget(Budget):
    def __init__(self, site, reason):
        super().__init__(clock=lambda:0.0)
        self.site,self.reason,self.fired,self.observations=site,reason,False,[]
        self.after_semantic=[]

    def _at(self, site):
        frame=sys._getframe(2)
        if self.fired:
            self.after_semantic.append(site)
            raise AssertionError("semantic operation after control stop")
        if site==self.site and frame.f_code.co_filename.replace('\\','/').endswith('/summaries_e2b_v1.py'):
            self.observations.append((site,frame.f_code.co_name,frame.f_lineno))
            self.fired=True
            raise BudgetStop(self.reason)

    def publication(self,*args):
        self._at('publication')
        return super().publication(*args)

    def start_round(self,*args):
        self._at('round')
        return super().start_round(*args)

    def transfer(self):
        if self.fired:self.after_semantic.append('transfer');raise AssertionError('transfer after stop')
        return super().transfer()


def stopped_at(site,reason):
    from .support_semantic_bridge import snippets
    f=bootstrap(snippets('py04') if site=='round' else None)
    admitted,program,permit=hand_program(f,recursive=site=='round')
    budget=SiteStopBudget(site,reason)
    engine=Engine(program,permit,budget,admitted.registry,identity_inputs=admitted.identity_inputs)
    result=engine.run()
    return f,budget,engine,result


def recursive_projection():
    from security_engine.semantics.closeout import initial_population
    from security_engine.semantics.artifacts import Projection,package
    f,a,p,permit,engine,result=pure_run(recursive=True)
    projection=Projection(a,initial_population(f.inputs),p,engine.budget)
    population,cov,records=projection.project(result,engine)
    return package(a,projection,population,cov,records)
