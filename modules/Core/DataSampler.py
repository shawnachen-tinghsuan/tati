from random import sample
from pandas import DataFrame

class MultiPositiveSampler:

    class MultiPositiveData:
        def __init__(self, anchor: str, positives: list[str]):
            self._anchor = anchor
            self._positives = positives
            self._iter_positives = iter(positives)
            self.visited = False
        
        def draw_pair(self) -> dict[str, str]:
            return {"anchor": self._anchor, "positive": sample(self._positives, 1)[0]}
        
        def next_pair(self) -> dict[str, str]:
            if self.visited:
                return self.draw_pair()
            try:
                return {"anchor": self._anchor, "positive": next(self._iter_positives)}
            except StopIteration:
                self.visited = True
                return self.draw_pair()
            
    def __init__(self, data: dict[str, list]):
        self._clusters = [self.MultiPositiveData(anchor, positives) for anchor, positives in data.items()]
        

    def aggregate_pairs(self) -> DataFrame:
        return DataFrame([cluster.next_pair() for cluster in self._clusters])
    
    @property
    def all_visited(self) -> bool:
        return all(cluster.visited for cluster in self._clusters)