import React from 'react';

export class InitialProp extends React.Component {
  state = { caption: this.props.initialCaption };

  render() {
    return <h2>{this.state.caption}</h2>;
  }
}

export class DefaultStateSlot extends React.Component {
  state = { defaultCaption: this.props.caption };

  render() {
    return <h2>{this.state.defaultCaption}</h2>;
  }
}

export class PropReadInRender extends React.Component {
  state = { caption: this.props.caption };

  render() {
    return <h2>{this.props.caption}</h2>;
  }
}

export class UpdatedByHandler extends React.Component {
  state = { caption: this.props.caption };

  reset = () => this.setState({ caption: '' });

  render() {
    return <button onClick={this.reset}>{this.state.caption}</button>;
  }
}

export class SyncedOnUpdate extends React.Component {
  state = { caption: this.props.caption };

  componentDidUpdate(prevProps) {
    if (prevProps.caption !== this.props.caption) {
      this.setState({ caption: this.props.caption });
    }
  }

  render() {
    return <h2>{this.state.caption}</h2>;
  }
}

export class DerivedState extends React.PureComponent {
  state = { caption: this.props.caption };

  static getDerivedStateFromProps(props) {
    return { caption: props.caption };
  }

  render() {
    return <h2>{this.state.caption}</h2>;
  }
}

export class ConstructorRebound extends React.Component {
  constructor(props) {
    super(props);
    props = { caption: 'Fallback heading' };
    this.state = { caption: props.caption };
  }

  render() {
    return <h2>{this.state.caption}</h2>;
  }
}

export class ExplicitStateWrite extends React.Component {
  state = { caption: this.props.caption };

  componentDidMount() {
    this.state.caption = 'Display preference';
  }

  render() {
    return <h2>{this.state.caption}</h2>;
  }
}
