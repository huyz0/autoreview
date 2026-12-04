import * as React from 'react';

type Props = { heading: string };
type State = { snapshot: string };

export class ClassField extends React.PureComponent<Props, State> {
  state: State = { snapshot: this.props.heading };

  render() {
    return <h2>{this.state.snapshot}</h2>;
  }
}
